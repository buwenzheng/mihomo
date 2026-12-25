package route

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/metacubex/http"
	"github.com/metacubex/http/httptest"
)

func mcpTestPost(t *testing.T, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mcpHandler().ServeHTTP(rec, req)
	return rec
}

func mcpTestDecode(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("invalid json response %q: %v", rec.Body.String(), err)
	}
	return out
}

func mcpTestCall(t *testing.T, name, args string) (bool, string) {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`
	rec := mcpTestPost(t, body)
	out := mcpTestDecode(t, rec)
	if out["error"] != nil {
		t.Fatalf("unexpected rpc error for %s: %v", name, out["error"])
	}
	res, ok := out["result"].(map[string]any)
	if !ok {
		t.Fatalf("missing result for %s: %v", name, out)
	}
	isErr, _ := res["isError"].(bool)
	content, _ := res["content"].([]any)
	text := ""
	if len(content) > 0 {
		if item, ok := content[0].(map[string]any); ok {
			text, _ = item["text"].(string)
		}
	}
	return isErr, text
}

func TestMCPInitialize(t *testing.T) {
	rec := mcpTestPost(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	out := mcpTestDecode(t, rec)
	res, ok := out["result"].(map[string]any)
	if !ok {
		t.Fatalf("missing result: %v", out)
	}
	if res["protocolVersion"] != "2025-06-18" {
		t.Fatalf("protocolVersion = %v", res["protocolVersion"])
	}
	if _, ok := res["serverInfo"].(map[string]any); !ok {
		t.Fatalf("missing serverInfo: %v", res)
	}
	caps, _ := res["capabilities"].(map[string]any)
	if _, ok := caps["tools"]; !ok {
		t.Fatalf("missing tools capability: %v", res)
	}
	// Unsupported client protocol version falls back to the server default.
	rec = mcpTestPost(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`)
	out = mcpTestDecode(t, rec)
	res = out["result"].(map[string]any)
	if res["protocolVersion"] != mcpProtocolVersion {
		t.Fatalf("fallback protocolVersion = %v, want %s", res["protocolVersion"], mcpProtocolVersion)
	}
}

func TestMCPNotificationAccepted(t *testing.T) {
	rec := mcpTestPost(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("want empty body, got %q", rec.Body.String())
	}
}

func TestMCPToolsList(t *testing.T) {
	rec := mcpTestPost(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	out := mcpTestDecode(t, rec)
	res := out["result"].(map[string]any)
	tools := res["tools"].([]any)
	want := []string{
		"mihomo_status", "get_config", "list_proxies", "get_proxy", "test_delay",
		"select_proxy", "set_mode", "list_rules", "toggle_rule", "list_connections",
		"close_connection", "close_all_connections", "get_traffic", "list_providers",
		"update_provider", "dns_query", "reload_config", "update_config", "update_subscription",
	}
	seen := map[string]bool{}
	for _, tl := range tools {
		m := tl.(map[string]any)
		name, _ := m["name"].(string)
		if seen[name] {
			t.Fatalf("duplicate tool %s", name)
		}
		seen[name] = true
		if m["description"] == "" {
			t.Fatalf("tool %s missing description", name)
		}
		schema, ok := m["inputSchema"].(map[string]any)
		if !ok || schema["type"] != "object" {
			t.Fatalf("tool %s has bad inputSchema: %v", name, m["inputSchema"])
		}
	}
	for _, name := range want {
		if !seen[name] {
			t.Errorf("missing tool %s", name)
		}
	}
	if len(tools) != len(want) {
		t.Errorf("tools count = %d, want %d", len(tools), len(want))
	}
}

func TestMCPUnknownToolAndMethod(t *testing.T) {
	rec := mcpTestPost(t, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nope","arguments":{}}}`)
	out := mcpTestDecode(t, rec)
	errObj, ok := out["error"].(map[string]any)
	if !ok || errObj["code"].(float64) != -32602 {
		t.Fatalf("want -32602 unknown tool, got %v", out)
	}

	rec = mcpTestPost(t, `{"jsonrpc":"2.0","id":4,"method":"does/not/exist"}`)
	out = mcpTestDecode(t, rec)
	errObj, ok = out["error"].(map[string]any)
	if !ok || errObj["code"].(float64) != -32601 {
		t.Fatalf("want -32601 unknown method, got %v", out)
	}
}

func TestMCPParseError(t *testing.T) {
	rec := mcpTestPost(t, `{"jsonrpc":`)
	out := mcpTestDecode(t, rec)
	errObj, ok := out["error"].(map[string]any)
	if !ok || errObj["code"].(float64) != -32700 {
		t.Fatalf("want -32700 parse error, got %v", out)
	}
}

func TestMCPGetNotAllowed(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	rec := httptest.NewRecorder()
	mcpHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
	if got := rec.Header().Get("Allow"); got != "POST" {
		t.Fatalf("Allow = %q, want POST", got)
	}
}

func TestMCPToolErrorsAreReported(t *testing.T) {
	isErr, text := mcpTestCall(t, "select_proxy", `{}`)
	if !isErr || !strings.Contains(text, "required") {
		t.Fatalf("select_proxy empty args: isError=%v text=%q", isErr, text)
	}
	isErr, text = mcpTestCall(t, "get_proxy", `{"name":"definitely-not-a-proxy"}`)
	if !isErr || !strings.Contains(text, "not found") {
		t.Fatalf("get_proxy missing: isError=%v text=%q", isErr, text)
	}
	isErr, text = mcpTestCall(t, "update_config", `{}`)
	if !isErr || !strings.Contains(text, "exactly one") {
		t.Fatalf("update_config no args: isError=%v text=%q", isErr, text)
	}
}

func TestMCPToolStatusCall(t *testing.T) {
	isErr, text := mcpTestCall(t, "mihomo_status", `{}`)
	if isErr {
		t.Fatalf("mihomo_status failed: %s", text)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		t.Fatalf("status result is not json: %q (%v)", text, err)
	}
	if _, ok := payload["version"]; !ok {
		t.Fatalf("status missing version: %v", payload)
	}
	if _, ok := payload["mode"]; !ok {
		t.Fatalf("status missing mode: %v", payload)
	}
}

func TestMCPNormalizeConfig(t *testing.T) {
	in := []byte("port: 4780\nsocks-port: 4781\nproxies: []\n")
	out := string(mcpNormalizeConfig(in))
	if !strings.Contains(out, "port: 7890\n") || !strings.Contains(out, "socks-port: 7891\n") {
		t.Fatalf("ports not normalized: %q", out)
	}
	if strings.Contains(out, "4780") || strings.Contains(out, "4781") {
		t.Fatalf("old ports still present: %q", out)
	}
	// Missing port keys are appended so the compose port mapping keeps working.
	out = string(mcpNormalizeConfig([]byte("proxies: []")))
	if !strings.Contains(out, "port: 7890\n") || !strings.Contains(out, "socks-port: 7891\n") {
		t.Fatalf("ports not appended: %q", out)
	}
}
