package main

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestResponsesToolTextFieldsAndOptIn(t *testing.T) {
	email := "synthetic-person" + "@example.com"
	items := []map[string]any{
		{"type": "web_search_call", "action": map[string]any{"type": "search", "query": email, "queries": []any{email}, "sources": []any{map[string]any{"type": "url", "url": "https://example.com"}}}},
		{"type": "web_search_call", "action": map[string]any{"type": "find_in_page", "pattern": email, "url": "https://example.com"}},
		{"type": "local_shell_call", "action": map[string]any{"type": "exec", "command": []any{"printf", email}, "env": map[string]any{"CONTACT": email}, "timeout_ms": 12, "working_directory": "/fixture"}},
		{"type": "local_shell_call", "call_id": "fixture-call", "action": map[string]any{"type": "exec", "user": "fixture-user", "working_directory": "/fixture/" + email, "command": []any{"true"}, "env": map[string]any{"SAFE": "ok"}}},
		{"type": "shell_call", "action": map[string]any{"commands": []any{"printf " + email}, "max_output_length": 12}},
		{"type": "apply_patch_call", "operation": map[string]any{"type": "update_file", "path": "fixture.txt", "diff": "+++ fixture.txt\n@@ -0,0 +1,2 @@\n+" + email + "\n-" + email}},
		{"type": "mcp_call", "arguments": `{ "contact": "` + email + `", "flag": true, "number":9007199254740993 }`},
		{"type": "tool_search_call", "arguments": map[string]any{"query": email, "limit": 3, "flag": true}},
	}
	for index, item := range items {
		item["id"], item["call_id"], item["name"], item["status"] = "fixture-id", "fixture-call", "fixture-name", "completed"
		raw, _ := json.Marshal(map[string]any{"input": []any{item}})
		p := newTestPlugin(t)
		result, err := p.redactPayload(raw)
		if err != nil || len(result.edits) != 0 {
			t.Fatalf("call case %d changed without opt-in", index)
		}
		p.cfg.RedactToolData = true
		result, err = p.redactPayload(raw)
		out, patchErr := applyBodyEdits(raw, result.edits)
		if err != nil || patchErr != nil || strings.Contains(string(out), email) || !strings.Contains(string(out), "[EMAIL]") {
			t.Fatalf("call case %d free text not redacted", index)
		}
		var parsed map[string][]map[string]any
		if json.Unmarshal(out, &parsed) != nil {
			t.Fatal("invalid result JSON")
		}
		for _, key := range []string{"type", "id", "call_id", "name", "status"} {
			if parsed["input"][0][key] != item[key] {
				t.Fatalf("envelope field %s changed", key)
			}
		}
		if item["type"] == "apply_patch_call" {
			want := "+++ fixture.txt\n@@ -0,0 +1,2 @@\n+[EMAIL]\n-[EMAIL]"
			got := parsed["input"][0]["operation"].(map[string]any)["diff"]
			if got != want {
				t.Fatal("patch line markers or redacted content changed")
			}
		}
		second, err := p.redactPayload(out)
		if err != nil || len(second.edits) != 0 {
			t.Fatal("Responses call not idempotent")
		}
	}
}

func TestResponsesToolOutputsScanWithoutOptIn(t *testing.T) {
	email := "synthetic-person" + "@example.com"
	for _, item := range []map[string]any{
		{"type": "local_shell_call_output", "output": email},
		{"type": "apply_patch_call_output", "output": email},
		{"type": "shell_call_output", "output": []any{map[string]any{"stdout": email, "stderr": email, "outcome": map[string]any{"type": "exit", "exit_code": 42}}}},
		{"type": "mcp_call", "arguments": "keep-me", "output": email, "error": email},
		{"type": "mcp_call", "error": map[string]any{"type": "mcp_protocol_error", "code": 42, "message": email}},
		{"type": "mcp_call", "error": map[string]any{"type": "http_error", "code": 500, "message": email}},
		{"type": "mcp_call", "error": map[string]any{"type": "mcp_tool_execution_error", "content": []any{map[string]any{"type": "text", "text": email}}}},
	} {
		raw, _ := json.Marshal(map[string]any{"input": []any{item}})
		p := newTestPlugin(t)
		result, err := p.redactPayload(raw)
		out, patchErr := applyBodyEdits(raw, result.edits)
		if err != nil || patchErr != nil || strings.Contains(string(out), email) {
			t.Fatalf("output %s leaked free text", item["type"])
		}
		if failure, ok := item["error"].(map[string]any); ok && failure["type"] == "mcp_tool_execution_error" {
			if !slices.Equal(result.hits, []string{"input[0].error.content[0].text"}) {
				t.Fatalf("wrong MCP text path: %v", result.hits)
			}
		}
		second, err := p.redactPayload(out)
		if err != nil || len(second.edits) != 0 {
			t.Fatal("Responses output not idempotent")
		}
	}
}

func patchBody(t *testing.T, diff string) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"input": []any{map[string]any{
		"type": "apply_patch_call", "operation": map[string]any{
			"type": "create_file", "path": "fixture.txt", "diff": diff,
		},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPatchDiffMultilineAndMarkers(t *testing.T) {
	plugin, err := buildPlugin([]byte("redact_tool_data: true\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	p := plugin.Capabilities.RequestInterceptor.(*privacyFilterPlugin)
	email := "user" + "@example.com"
	digits := "44 20 " + "7946 0958"
	// Low entropy dummy data ensures the multiline rule itself must match.
	begin, end := "-----BEGIN RSA "+"PRIVATE KEY-----", "-----END RSA "+"PRIVATE KEY-----"
	content := strings.Repeat("A", 80)
	curl := "+curl \\\n+-H 'Authorization: "
	cases := []struct{ name, diff, want string }{
		{"markers", "---" + email + "\n+++" + email + "\n+" + email + "\n-" + email,
			"---[EMAIL]\n+++[EMAIL]\n+[EMAIL]\n-[EMAIL]"},
		{"phones", "+" + digits + "\n++" + digits + "\n-+" + digits, "+" + digits + "\n+[PHONE]\n-[PHONE]"},
		{"added", "+" + begin + "\n+" + content + "\n+" + end + "\n+after\n",
			"+[SECRET]\n+[SECRET]\n+[SECRET]\n+after\n"},
		{"removed", "-" + begin + "\r\n-" + content + "\r\n-" + end,
			"-[SECRET]\r\n-[SECRET]\r\n-[SECRET]"},
		{"mixed", " " + begin + "\n-" + content + "\n+" + content + "\n " + end,
			" [SECRET]\n-[SECRET]\n+[SECRET]\n [SECRET]"},
		{"curl", curl + "Abcde6789'\n", curl + "[SECRET]'\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, hits, err := redactedBody(p, patchBody(t, tc.diff))
			if err != nil || !bytes.Equal(out, patchBody(t, tc.want)) {
				t.Fatal("patch content, markers or line endings incorrect")
			}
			if !slices.Equal(hits, []string{"input[0].operation.diff"}) {
				t.Fatalf("wrong diff path: %v", hits)
			}
			if again, hits, err := redactedBody(p, out); err != nil || again != nil || len(hits) != 0 {
				t.Fatal("second scan changed redacted patch")
			}
		})
	}
}

func TestPatchDiffWholeFieldCache(t *testing.T) {
	p := newTestPlugin(t)
	p.cfg.RedactToolData = true
	p.cache = newRedactionCache()
	email := "fixture" + "@example.com"
	prefix := strings.Repeat("+short line\n", minCacheTextBytes/12+1)
	diff := prefix + "+" + email
	clean := prefix + "+[EMAIL]"
	// Warm the ordinary-text cache with identical bytes and different semantics.
	if got := p.cache.redact(diff, p.filter.Redact); got.redacted != prefix+"[EMAIL]" {
		t.Fatal("invalid ordinary-text fixture")
	}
	raw := patchBody(t, diff)
	want := patchBody(t, clean)
	for range 2 {
		out, hits, err := redactedBody(p, raw)
		if err != nil || !bytes.Equal(out, want) || !slices.Equal(hits, []string{"input[0].operation.diff"}) {
			t.Fatal("cached patch differs from expected result")
		}
		if again, hits, err := redactedBody(p, out); err != nil || again != nil || len(hits) > 0 {
			t.Fatal("clean patch was edited")
		}
	}
	for text, expected := range map[string]cachedRedaction{
		diff: {hit: true, redacted: clean}, clean: {},
	} {
		key := cacheTestKey(text)
		key.diff = true
		if got, ok := p.cache.get(key); !ok || got != expected {
			t.Fatal("missing or incorrect whole-field cache entry")
		}
	}
	if len(p.cache.items) != 3 {
		t.Fatal("patch and plain text cache entries not isolated")
	}
	assertCacheBounds(t, p.cache)
}

func TestResponsesToolsPreserveDefinitionsOpaqueDataAndUnknownFields(t *testing.T) {
	email := "synthetic-person" + "@example.com"
	items := []any{
		map[string]any{"type": "tool_search_output", "id": email, "tools": []any{map[string]any{"type": "function", "name": email, "description": email}}},
		map[string]any{"type": "unknown_tool_call", "arguments": email, "action": map[string]any{"query": email}},
		map[string]any{"type": "web_search_call", "action": map[string]any{"type": "unknown_action", "query": email}},
		map[string]any{"type": "mcp_call", "error": map[string]any{"type": "unknown_error", "message": email}},
		map[string]any{"type": "mcp_call", "error": map[string]any{"type": "mcp_tool_execution_error", "content": map[string]any{"unrecognized": email}}},
		map[string]any{"type": "shell_call_output", "output": []any{map[string]any{"outcome": map[string]any{"type": email}, "unknown": email}}},
		map[string]any{"type": "web_search_call", "action": map[string]any{"type": "open_page", "url": "https://example.com/" + email}},
	}
	raw, _ := json.Marshal(map[string]any{"input": items})
	p := newTestPlugin(t)
	p.cfg.RedactToolData = true
	result, err := p.redactPayload(raw)
	if err != nil || len(result.edits) != 0 || result.body != nil {
		t.Fatal("unknown/opaque fields or tool definitions changed")
	}
}
