package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"

	"github.com/gnod-x/cpa-plugin-pii-filter/internal/filter"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

type privacyFilterPlugin struct {
	cfg       privacyFilterConfig
	pluginDir string
	filter    *filter.Filter
	cache     *redactionCache
	// bodyEdits reports whether the host applies RequestInterceptResponse.BodyEdits
	// (schema 8+). Older hosts ignore them, so the full body is returned instead.
	bodyEdits bool
}

var _ pluginapi.RequestInterceptor = (*privacyFilterPlugin)(nil)

func (p *privacyFilterPlugin) HandleRequestComplete(_ context.Context, _ pluginapi.RequestCompletion) error {
	p.reclaimRequestMemory()
	return nil
}

func (p *privacyFilterPlugin) reclaimRequestMemory() {
	if p.cfg.MemoryLimitMiB > 0 {
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		if stats.HeapSys-stats.HeapReleased > uint64(p.cfg.MemoryLimitMiB)<<20 {
			debug.FreeOSMemory()
		}
	}
}

// Serialize the parse/scan phase, not the lifetime of upstream SSE requests.
// Each ABI call already owns a request clone; avoid multiplying scan heaps.
var piiScanMu sync.Mutex

func (p *privacyFilterPlugin) Identifier() string {
	return privacyFilterProvider
}

func (p *privacyFilterPlugin) InterceptRequestBeforeAuth(ctx context.Context, req pluginapi.RequestInterceptRequest) (pluginapi.RequestInterceptResponse, error) {
	return p.interceptRequest(ctx, req)
}

// InterceptRequestAfterAuth redacts again because other plugins can add text
// after the before-auth pass: lower-priority before-auth interceptors and
// higher-priority after-auth interceptors both run later in the chain.
// Redaction is idempotent, so already-clean text produces no hits.
func (p *privacyFilterPlugin) InterceptRequestAfterAuth(ctx context.Context, req pluginapi.RequestInterceptRequest) (pluginapi.RequestInterceptResponse, error) {
	return p.interceptRequest(ctx, req)
}

func (p *privacyFilterPlugin) interceptRequest(ctx context.Context, req pluginapi.RequestInterceptRequest) (pluginapi.RequestInterceptResponse, error) {
	resp := pluginapi.RequestInterceptResponse{}

	if p.cfg.shouldSkip(req.Model, req.RequestedModel, req.SourceFormat) {
		return resp, nil
	}
	if len(req.Body) == 0 {
		return resp, nil
	}
	piiScanMu.Lock()
	defer piiScanMu.Unlock()

	result, err := p.redactPayload(req.Body)
	if err != nil {
		pluginLog(ctx, logLevelWarn, "privacy filter failed to process request body: "+err.Error(), map[string]any{
			"error": err.Error(),
		})
		return resp, nil
	}
	if result.body == nil && len(result.edits) == 0 {
		return resp, nil
	}
	if len(result.hits) > 0 {
		// Keep log volume bounded even when a large history contains many hits.
		const maxLoggedFields = 12
		paths := result.hits[:min(len(result.hits), maxLoggedFields)]
		message := fmt.Sprintf("privacy filter redacted %d field(s): %s", len(result.hits), strings.Join(paths, ", "))
		if len(paths) < len(result.hits) {
			message += " (additional fields omitted)"
		}
		pluginLog(ctx, logLevelInfo, message, map[string]any{
			"redacted_count":  len(result.hits),
			"redacted_fields": paths,
		})
	}
	if result.body == nil && !p.bodyEdits {
		if result.body, err = applyBodyEdits(req.Body, result.edits); err != nil {
			pluginLog(ctx, logLevelWarn, "privacy filter failed to apply redactions: "+err.Error(), map[string]any{
				"error": err.Error(),
			})
			return resp, nil
		}
		result.edits = nil
	}
	resp.Body = result.body
	resp.BodyEdits = result.edits
	resp.ClearHeaders = []string{"Content-MD5", "Digest", "Content-Digest", "Repr-Digest"}
	return resp, nil
}

type redactResult struct {
	// edits are byte-range replacements against the original body. They are
	// used whenever the body can be patched in place, which keeps every other
	// byte (key order, number formatting, whitespace) exactly as the client sent it.
	edits []pluginapi.RequestBodyEdit
	// body replaces the whole request when the original had to be normalized
	// first (duplicate keys or extreme nesting).
	body []byte
	hits []string
}

// redactPayload returns the body changes and the JSON paths of the redacted
// fields. Non-JSON bodies pass through untouched.
func (p *privacyFilterPlugin) redactPayload(body []byte) (redactResult, error) {
	root, err := parseJSONSpans(body)
	if errors.Is(err, errNeedsNormalize) {
		return p.redactNormalized(body)
	}
	if err != nil {
		return redactResult{}, nil
	}
	payload, ok := root.(map[string]any)
	if !ok {
		return redactResult{}, nil
	}
	r := &redaction{filter: p.filter, cache: p.cache, toolData: p.cfg.RedactToolData}
	r.payload(payload, "")
	if r.err != nil {
		return redactResult{}, r.err
	}
	return redactResult{edits: r.edits, hits: r.hits}, nil
}

// redactNormalized handles bodies whose duplicate keys could hide text from
// the walker. The normalized body is always returned, even without hits, so
// the upstream never sees a duplicate the walker skipped.
func (p *privacyFilterPlugin) redactNormalized(body []byte) (redactResult, error) {
	normalized, err := normalizeJSON(body)
	if err != nil {
		return redactResult{}, fmt.Errorf("failed to normalize request: %w", err)
	}
	inner, err := p.redactPayload(normalized)
	if err != nil {
		return redactResult{}, err
	}
	if inner.body != nil {
		return redactResult{}, fmt.Errorf("normalized request still needs normalization")
	}
	patched, err := applyBodyEdits(normalized, inner.edits)
	if err != nil {
		return redactResult{}, err
	}
	return redactResult{body: patched, hits: inner.hits}, nil
}

// applyBodyEdits splices edits that are sorted and non-overlapping, as the
// walker produces them.
func applyBodyEdits(body []byte, edits []pluginapi.RequestBodyEdit) ([]byte, error) {
	sorted := append([]pluginapi.RequestBodyEdit(nil), edits...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Start < sorted[j].Start })
	out := make([]byte, 0, len(body))
	prev := 0
	for _, e := range sorted {
		if e.Start < prev || e.End < e.Start || e.End > len(body) {
			return nil, fmt.Errorf("invalid body edit [%d:%d]", e.Start, e.End)
		}
		out = append(out, body[prev:e.Start]...)
		out = append(out, e.Replacement...)
		prev = e.End
	}
	return append(out, body[prev:]...), nil
}

// redaction walks the prompt-bearing fields of the client request formats the
// host passes to interceptors. The optional tool-data mode also visits
// selected string values inside unsigned tool arguments and results.
type redaction struct {
	filter   *filter.Filter
	cache    *redactionCache
	hits     []string
	edits    []pluginapi.RequestBodyEdit
	err      error
	toolData bool
}

// stringValue returns the decoded text of a JSON string node.
func stringValue(v any) (string, bool) {
	s, ok := v.(*jsonString)
	if !ok {
		return "", false
	}
	return s.value, true
}

func (r *redaction) payload(m map[string]any, path string) bool {
	changed := false
	// messages: OpenAI chat and Claude. input: OpenAI Responses. contents: Gemini.
	for _, key := range []string{"messages", "input", "contents"} {
		changed = r.itemsField(m, key, path) || changed
	}
	// system: Claude. instructions: OpenAI Responses.
	for _, key := range []string{"system", "instructions"} {
		changed = r.contentField(m, key, path) || changed
	}
	for _, key := range []string{"systemInstruction", "system_instruction"} {
		if instruction, ok := m[key].(map[string]any); ok {
			changed = r.item(instruction, joinPath(path, key)) || changed
		}
	}
	changed = r.promptField(m, path) || changed
	// Gemini CLI wraps a Gemini request in a top-level "request" object.
	if inner, ok := m["request"].(map[string]any); ok && path == "" {
		changed = r.payload(inner, "request") || changed
	}
	return changed
}

func (r *redaction) itemsField(m map[string]any, key, path string) bool {
	path = joinPath(path, key)
	switch v := m[key].(type) {
	case *jsonString:
		return r.stringField(m, key, path)
	case []any:
		changed := false
		for i, item := range v {
			if itemMap, ok := item.(map[string]any); ok {
				changed = r.item(itemMap, fmt.Sprintf("%s[%d]", path, i)) || changed
			}
		}
		return changed
	}
	return false
}

// item handles a single conversation entry: an OpenAI/Claude message, an
// OpenAI Responses input item, or a Gemini content / system instruction.
func (r *redaction) item(m map[string]any, path string) bool {
	changed := r.contentField(m, "content", path)
	typ, _ := stringValue(m["type"])
	changed = r.responsesTool(m, typ, path) || changed
	if typ == "function_call_output" || typ == "custom_tool_call_output" {
		changed = r.contentField(m, "output", path) || changed
		if r.toolData {
			if output, ok := m["output"].(map[string]any); ok {
				changed = r.data(output, joinPath(path, "output")) || changed
			}
		}
	}
	if r.toolData {
		if typ == "function_call" {
			changed = r.arguments(m, "arguments", path) || changed
		}
		if typ == "custom_tool_call" {
			changed = r.arguments(m, "input", path) || changed
		}
		for _, key := range []string{"tool_calls", "function_call"} {
			if calls, ok := m[key].([]any); ok {
				for i, call := range calls {
					if call, ok := call.(map[string]any); ok {
						if function, ok := call["function"].(map[string]any); ok {
							changed = r.arguments(function, "arguments", fmt.Sprintf("%s.%s[%d].function", path, key, i)) || changed
						}
					}
				}
			} else if function, ok := m[key].(map[string]any); ok {
				changed = r.arguments(function, "arguments", joinPath(path, key)) || changed
			}
		}
	}
	if typ == "agent_message" {
		changed = r.stringField(m, "text", joinPath(path, "text")) || changed
	}
	if typ == "reasoning" {
		changed = r.contentField(m, "summary", path) || changed
	}
	if parts, ok := m["parts"].([]any); ok {
		changed = r.parts(parts, joinPath(path, "parts")) || changed
	}
	return changed
}

// These paths follow OpenAI's generated Responses types. Select payload fields
// explicitly: never recurse through an action/error envelope or tool definitions.
func (r *redaction) responsesTool(m map[string]any, typ, path string) bool {
	changed := false
	fields := func(obj map[string]any, parent string, keys ...string) {
		for _, key := range keys {
			changed = r.data(obj[key], joinPath(parent, key)) || changed
		}
	}
	action, _ := m["action"].(map[string]any)
	actionPath := joinPath(path, "action")
	switch typ {
	case "web_search_call":
		if r.toolData {
			kind, _ := stringValue(action["type"])
			switch kind {
			case "search":
				fields(action, actionPath, "query", "queries")
			case "find_in_page":
				fields(action, actionPath, "pattern")
			}
		}
	case "local_shell_call":
		if r.toolData {
			kind, _ := stringValue(action["type"])
			if kind == "exec" {
				fields(action, actionPath, "command", "env", "working_directory")
			}
		}
	case "shell_call":
		if r.toolData {
			fields(action, actionPath, "commands")
		}
	case "apply_patch_call":
		if r.toolData {
			operation, _ := m["operation"].(map[string]any)
			kind, _ := stringValue(operation["type"])
			if kind == "create_file" || kind == "update_file" {
				opPath := joinPath(path, "operation")
				changed = r.patchDiff(operation, "diff", opPath) || changed
			}
		}
	case "tool_search_call":
		if r.toolData {
			changed = r.arguments(m, "arguments", path)
		}
	case "mcp_call":
		if r.toolData {
			changed = r.arguments(m, "arguments", path)
		}
		// Results use the same always-on text policy as function_call_output.
		changed = r.contentField(m, "output", path) || changed
		if node, ok := m["error"].(*jsonString); ok {
			changed = r.text(node, joinPath(path, "error")) || changed
		} else if failure, ok := m["error"].(map[string]any); ok {
			kind, _ := stringValue(failure["type"])
			switch kind {
			case "mcp_protocol_error", "http_error":
				changed = r.contentField(failure, "message", joinPath(path, "error")) || changed
			case "mcp_tool_execution_error":
				changed = r.mcpErrorText(failure["content"], joinPath(joinPath(path, "error"), "content")) || changed
			}
		}
	case "local_shell_call_output", "apply_patch_call_output":
		changed = r.contentField(m, "output", path)
	case "shell_call_output":
		if output, ok := m["output"].([]any); ok {
			for i, row := range output {
				if row, ok := row.(map[string]any); ok {
					rowPath := fmt.Sprintf("%s.output[%d]", path, i)
					for _, key := range []string{"stdout", "stderr"} {
						changed = r.contentField(row, key, rowPath) || changed
					}
				}
			}
		}
		// tool_search_output contains only tool definitions and identity/status
		// fields in the official schema. There is no free-text payload to scan.
	}
	return changed
}

// Cache the entire diff before preparing the scan view, including on clean hits.
func (r *redaction) patchDiff(m map[string]any, key, path string) bool {
	node, ok := m[key].(*jsonString)
	if !ok || node.value == "" {
		return false
	}
	result := r.cache.redactField(node.value, true, r.filter.RedactDiff)
	return result.hit && r.replaceText(node, joinPath(path, key), result.redacted)
}

// MCP execution-error content is open-ended in the official schema. Redact
// only explicitly typed text blocks; unknown content shapes remain opaque.
func (r *redaction) mcpErrorText(value any, path string) bool {
	changed := false
	switch value := value.(type) {
	case []any:
		for i, item := range value {
			changed = r.mcpErrorText(item, fmt.Sprintf("%s[%d]", path, i)) || changed
		}
	case map[string]any:
		typ, _ := stringValue(value["type"])
		if typ == "text" {
			changed = r.stringField(value, "text", joinPath(path, "text"))
		}
	}
	return changed
}

func (r *redaction) parts(parts []any, path string) bool {
	changed := false
	for i, part := range parts {
		if partMap, ok := part.(map[string]any); ok {
			changed = r.part(partMap, fmt.Sprintf("%s[%d]", path, i)) || changed
		}
	}
	return changed
}

func (r *redaction) part(m map[string]any, path string) bool {
	// Gemini thought parts are bound to a thoughtSignature; rewriting their
	// text would make the upstream reject the signature.
	if thought, _ := m["thought"].(bool); thought {
		return false
	}
	typ, _ := stringValue(m["type"])
	if typ == "thinking" || typ == "redacted_thinking" || m["thoughtSignature"] != nil || m["thought_signature"] != nil {
		return false
	}
	changed := r.stringField(m, "text", joinPath(path, "text"))
	if typ == "tool_result" {
		changed = r.contentField(m, "content", path) || changed
	}
	if r.toolData {
		if typ == "tool_use" {
			changed = r.data(m["input"], joinPath(path, "input")) || changed
		}
		for _, key := range []string{"functionCall", "function_call", "functionResponse", "function_response"} {
			if function, ok := m[key].(map[string]any); ok {
				for _, field := range []string{"args", "response"} {
					changed = r.data(function[field], joinPath(joinPath(path, key), field)) || changed
				}
			}
		}
	}
	return changed
}

// data scans only values of an explicitly selected unsigned tool payload.
// Envelope IDs/names, schema keys and non-string scalar types never change.
func (r *redaction) data(value any, path string) bool {
	changed := false
	switch value := value.(type) {
	case *jsonString:
		return r.text(value, path)
	case []any:
		for i, item := range value {
			changed = r.data(item, fmt.Sprintf("%s[%d]", path, i)) || changed
		}
	case map[string]any:
		if opaqueToolData(value) {
			return false
		}
		for key, item := range value {
			switch key {
			case "signature", "thoughtSignature", "thought_signature", "encrypted_content", "image_url", "image_data", "file_data", "inlineData", "inline_data", "fileData", "file_data_uri":
				continue
			}
			// Tool payload keys are client data and may contain private text.
			itemPath := joinPath(path, "*")
			if node, ok := item.(*jsonString); ok && secretDataKey(key) {
				literal, err := encodeJSONString(node.value)
				if err != nil {
					r.err = err
					return changed
				}
				prefix := key + ": "
				result := r.cache.redact(prefix+literal, r.filter.Redact)
				var cleaned string
				if result.hit && strings.HasPrefix(result.redacted, prefix) {
					value := strings.TrimPrefix(result.redacted, prefix)
					if json.Unmarshal([]byte(value), &cleaned) != nil {
						// A whole-value rule can replace the surrounding quotes as
						// well. Re-encode that replacement as the string value.
						cleaned = value
					}
					changed = r.replaceText(node, itemPath, cleaned) || changed
					continue
				}
			}
			changed = r.data(item, itemPath) || changed
		}
	}
	return changed
}

func opaqueToolData(value map[string]any) bool {
	if value["thoughtSignature"] != nil || value["thought_signature"] != nil {
		return true
	}
	if thought, _ := value["thought"].(bool); thought {
		return true
	}
	typ, _ := stringValue(value["type"])
	switch typ {
	case "image", "input_image", "file", "input_file", "thinking", "redacted_thinking":
		return true
	}
	return false
}

func secretDataKey(key string) bool {
	key = strings.ToLower(strings.ReplaceAll(key, "-", "_"))
	switch key {
	case "password", "passwd", "pwd", "secret", "token", "api_key", "apikey", "access_token", "access_key", "auth_token", "authorization":
		return true
	}
	return false
}

func (r *redaction) arguments(m map[string]any, key, path string) bool {
	node, ok := m[key].(*jsonString)
	if !ok {
		return r.data(m[key], joinPath(path, key))
	}
	raw := []byte(node.value)
	inner, err := parseJSONSpans(raw)
	normalized := errors.Is(err, errNeedsNormalize)
	if errors.Is(err, errNeedsNormalize) {
		raw, err = normalizeJSON(raw)
		if err == nil {
			inner, err = parseJSONSpans(raw)
		}
	}
	if err != nil {
		return r.text(node, joinPath(path, key))
	}
	nested := &redaction{filter: r.filter, cache: r.cache, toolData: true}
	if !nested.data(inner, joinPath(path, key)) {
		if normalized {
			return r.replaceText(node, joinPath(path, key), string(raw))
		}
		return false
	}
	patched, err := applyBodyEdits(raw, nested.edits)
	if err != nil || nested.err != nil {
		r.err = fmt.Errorf("failed to redact nested tool data")
		return false
	}
	return r.replaceText(node, joinPath(path, key), string(patched))
}

// contentField redacts a value that is either plain text or a list of parts.
func (r *redaction) contentField(m map[string]any, key, path string) bool {
	path = joinPath(path, key)
	switch v := m[key].(type) {
	case *jsonString:
		return r.stringField(m, key, path)
	case []any:
		return r.parts(v, path)
	}
	return false
}

// promptField handles the image/video generation prompt (a string or a list of
// strings). Completions requests never reach interceptors in this shape: the
// host converts them to chat completions first.
func (r *redaction) promptField(m map[string]any, path string) bool {
	path = joinPath(path, "prompt")
	switch v := m["prompt"].(type) {
	case *jsonString:
		return r.stringField(m, "prompt", path)
	case []any:
		changed := false
		for i, item := range v {
			if text, ok := item.(*jsonString); ok {
				changed = r.text(text, fmt.Sprintf("%s[%d]", path, i)) || changed
			}
		}
		return changed
	}
	return false
}

func (r *redaction) stringField(m map[string]any, key, path string) bool {
	text, ok := m[key].(*jsonString)
	if !ok {
		return false
	}
	return r.text(text, path)
}

// text redacts one string node and records an edit replacing its raw literal.
func (r *redaction) text(node *jsonString, path string) bool {
	result := r.cache.redact(node.value, r.filter.Redact)
	if !result.hit || result.redacted == node.value {
		return false
	}
	return r.replaceText(node, path, result.redacted)
}

func (r *redaction) replaceText(node *jsonString, path, cleaned string) bool {
	if cleaned == node.value {
		return false
	}
	literal, err := encodeJSONString(cleaned)
	if err != nil {
		r.err = fmt.Errorf("failed to encode redacted text at %s: %w", path, err)
		return false
	}
	r.hits = append(r.hits, path)
	r.edits = append(r.edits, pluginapi.RequestBodyEdit{Start: node.start, End: node.end, Replacement: literal})
	return true
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}
