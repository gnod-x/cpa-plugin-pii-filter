package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestStructuredToolPathsDoNotRecordInputKeys(t *testing.T) {
	p := newTestPlugin(t)
	p.cfg.RedactToolData = true
	privateKey := "fixture-key" + "@example.test"
	raw, err := json.Marshal(map[string]any{"input": []any{map[string]any{
		"type": "custom_tool_call_output",
		"output": map[string]any{privateKey: []any{
			map[string]any{"contact": "fixture-address" + "@example.test"},
		}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.redactPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(result.hits, []string{"input[0].output.*[0].*"}) {
		t.Fatal("log paths must describe the structure without recording input keys")
	}
	out, err := applyBodyEdits(raw, result.edits)
	if err != nil || !strings.Contains(string(out), privateKey) || !strings.Contains(string(out), "[EMAIL]") {
		t.Fatal("filter must preserve the JSON key and redact the selected value")
	}
}

func TestUnsignedStructuredToolDataRedactsWithoutChangingTypes(t *testing.T) {
	plugin, err := buildPlugin([]byte("redact_tool_data: true\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	p := plugin.Capabilities.RequestInterceptor.(*privacyFilterPlugin)
	p.cfg.RedactToolData = true
	secret := "fixture-" + "credential7"
	email := "fixture-person" + "@example.com"
	arguments := `{ "password": "` + secret + `", "nested": [{"email":"` + email + `"}], "number":9007199254740993, "flag":true }`
	body := map[string]any{
		"input": []any{
			map[string]any{"type": "function_call", "call_id": "fixture-id", "name": "fixture-tool", "arguments": arguments},
			map[string]any{"type": "custom_tool_call", "call_id": "custom-id", "name": "exec", "input": arguments},
			map[string]any{"type": "function_call_output", "call_id": "fixture-id", "output": map[string]any{"nested": []any{map[string]any{"password": secret}}}},
		},
		"messages": []any{map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"id": "chat-id", "function": map[string]any{"name": "fixture-tool", "arguments": arguments}}}, "content": []any{map[string]any{"type": "tool_use", "id": "claude-id", "name": "fixture-tool", "input": map[string]any{"password": secret, "count": 42}}}}},
		"contents": []any{map[string]any{"parts": []any{map[string]any{"functionCall": map[string]any{"name": "fixture-tool", "args": map[string]any{"password": secret}}}, map[string]any{"functionResponse": map[string]any{"name": "fixture-tool", "response": map[string]any{"password": secret}}}}}},
	}
	raw, _ := json.Marshal(body)
	result, err := p.redactPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	out, err := applyBodyEdits(raw, result.edits)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), secret) || strings.Contains(string(out), email) {
		t.Fatal("unsigned tool data leaked")
	}
	var parsed struct {
		Input []struct{ Arguments, Input string }
	}
	if json.Unmarshal(out, &parsed) != nil {
		t.Fatal("outer JSON became invalid")
	}
	for _, nested := range []string{parsed.Input[0].Arguments, parsed.Input[1].Input} {
		if !json.Valid([]byte(nested)) || !strings.Contains(nested, `9007199254740993`) || !strings.Contains(nested, `"flag":true`) {
			t.Fatal("argument JSON or scalar types changed")
		}
	}
	for _, id := range []string{"fixture-id", "custom-id", "chat-id", "claude-id", "fixture-tool"} {
		if !strings.Contains(string(out), id) {
			t.Fatal("tool identity changed")
		}
	}
	second, err := p.redactPayload(out)
	if err != nil || len(second.edits) != 0 || second.body != nil {
		t.Fatal("tool redaction is not idempotent")
	}
}

func TestSignedAndOpaqueToolValuesRemainByteIdentical(t *testing.T) {
	p := newTestPlugin(t)
	p.cfg.RedactToolData = true
	body := []byte(`{"messages":[{"content":[{"type":"thinking","thinking":"password: fixture-credential7","signature":"fixture-signature"}]}],"contents":[{"parts":[{"text":"password: fixture-credential7","thoughtSignature":"fixture-signature"}]}],"input":[{"type":"function_call_output","output":{"values":[{"type":"input_image","image_url":"data:image/png;base64,fixture"},{"type":"thinking","thinking":"password: fixture-credential7"}],"signature":"password: fixture-credential7"}}]}`)
	result, err := p.redactPayload(body)
	if err != nil || len(result.edits) != 0 || result.body != nil {
		t.Fatal("opaque or signed data changed")
	}
}

func TestToolDataOptInAndEmbeddedJSONLayout(t *testing.T) {
	p := newTestPlugin(t)
	body := []byte(`{"input":[{"type":"function_call","arguments":"{ \"password\":\"fixture-credential7\", \"count\":9007199254740993 }"}]}`)
	result, err := p.redactPayload(body)
	if err != nil || len(result.edits) != 0 {
		t.Fatal("default changed structured data")
	}
	p.cfg.RedactToolData = true
	result, err = p.redactPayload(body)
	if err != nil {
		t.Fatal(err)
	}
	out, err := applyBodyEdits(body, result.edits)
	if err != nil {
		t.Fatal(err)
	}
	var before, after map[string]any
	json.Unmarshal(body, &before)
	json.Unmarshal(out, &after)
	value := before["input"].([]any)[0].(map[string]any)["arguments"].(string)
	want := strings.ReplaceAll(value, "fixture-credential7", "[SECRET]")
	if !reflect.DeepEqual(after["input"].([]any)[0].(map[string]any)["arguments"], want) {
		t.Fatal("embedded JSON formatting changed")
	}
}
