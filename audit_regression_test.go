package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAuditCustomOutputAndUnsignedSummary(t *testing.T) {
	plugin, err := buildPlugin(nil, "")
	if err != nil {
		t.Fatal(err)
	}
	p := plugin.Capabilities.RequestInterceptor.(*privacyFilterPlugin)
	for _, item := range []map[string]any{
		{"type": "custom_tool_call_output", "call_id": "c", "output": "password: fixture-password7"},
		{"type": "custom_tool_call_output", "call_id": "c", "output": []any{map[string]any{"type": "input_text", "text": "password: fixture-password7"}, map[string]any{"type": "input_image", "image_url": "data:synthetic"}}},
		{"type": "agent_message", "text": "password: fixture-password7"},
		{"type": "reasoning", "summary": []any{map[string]any{"type": "summary_text", "text": "password: fixture-password7"}}, "encrypted_content": "fixture-encrypted-original"},
	} {
		body, _ := json.Marshal(map[string]any{"input": []any{item}})
		result, err := p.redactPayload(body)
		if err != nil {
			t.Fatal(err)
		}
		out, err := applyBodyEdits(body, result.edits)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), "fixture-password7") {
			t.Fatalf("unredacted supported text type=%v", item["type"])
		}
		if item["call_id"] != nil && !strings.Contains(string(out), `"call_id":"c"`) {
			t.Fatal("call id changed")
		}
		if item["encrypted_content"] != nil && !strings.Contains(string(out), `"encrypted_content":"fixture-encrypted-original"`) {
			t.Fatal("reasoning ciphertext changed")
		}
	}
}
