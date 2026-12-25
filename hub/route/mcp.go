package route

import (
	"encoding/json"
	"io"

	"github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
)

// MCP (Model Context Protocol) server exposed on the external controller.
// Stateless Streamable HTTP: one JSON-RPC message per POST, plain JSON replies.
const (
	mcpProtocolVersion = "2025-06-18"
	mcpMaxBody         = 1 << 20
)

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpRPCError    `json:"error,omitempty"`
}

type mcpRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func mcpHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		mcpPost(w, r)
	})
}

func mcpPost(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, mcpMaxBody))
	if err != nil {
		writeMCPError(w, nil, -32700, "parse error")
		return
	}
	var req mcpRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeMCPError(w, nil, -32700, "parse error")
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		writeMCPError(w, req.ID, -32600, "invalid request")
		return
	}
	// Notifications carry no id: notifications/initialized, notifications/cancelled, ...
	if len(req.ID) == 0 || string(req.ID) == "null" {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		pv := mcpProtocolVersion
		switch p.ProtocolVersion {
		case "2024-11-05", "2025-03-26", "2025-06-18":
			pv = p.ProtocolVersion
		}
		writeMCPResult(w, req.ID, map[string]any{
			"protocolVersion": pv,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "mihomo", "version": C.Version},
		})
	case "ping":
		writeMCPResult(w, req.ID, map[string]any{})
	case "tools/list":
		writeMCPResult(w, req.ID, map[string]any{"tools": mcpToolList()})
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
			writeMCPError(w, req.ID, -32602, "invalid params")
			return
		}
		tool := findMCPTool(p.Name)
		if tool == nil {
			writeMCPError(w, req.ID, -32602, "unknown tool: "+p.Name)
			return
		}
		res, err := tool.handler(r.Context(), p.Arguments)
		if err != nil {
			writeMCPResult(w, req.ID, map[string]any{
				"content": []any{map[string]any{"type": "text", "text": err.Error()}},
				"isError": true,
			})
			return
		}
		out, _ := json.Marshal(res)
		writeMCPResult(w, req.ID, map[string]any{
			"content": []any{map[string]any{"type": "text", "text": string(out)}},
			"isError": false,
		})
	default:
		writeMCPError(w, req.ID, -32601, "method not found: "+req.Method)
	}
}

func writeMCPResult(w http.ResponseWriter, id json.RawMessage, result any) {
	writeMCP(w, mcpResponse{JSONRPC: "2.0", ID: id, Result: result})
}

func writeMCPError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	writeMCP(w, mcpResponse{JSONRPC: "2.0", ID: id, Error: &mcpRPCError{Code: code, Message: msg}})
}

func writeMCP(w http.ResponseWriter, resp mcpResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}
