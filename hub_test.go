package main

import (
	"testing"
)

func TestUpstreamSlug(t *testing.T) {
	if got := upstreamSlug("Prod Postgres MCP!", "up_123"); got != "prod-postgres-mcp" {
		t.Fatalf("got %q, want %q", got, "prod-postgres-mcp")
	}
	if got := upstreamSlug("   ", "up_999"); got != "up_999" {
		t.Fatalf("got %q, want fallback %q", got, "up_999")
	}
}

func TestParseMCPTools(t *testing.T) {
	plain := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"query"},{"name":"list_docs"}]}}`)
	tools := parseMCPTools(plain)
	if len(tools) != 2 || tools[0]["name"] != "query" {
		t.Fatalf("plain JSON parse failed: %+v", tools)
	}

	sse := []byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"ask_question\"}]}}\n\n")
	toolsSSE := parseMCPTools(sse)
	if len(toolsSSE) != 1 || toolsSSE[0]["name"] != "ask_question" {
		t.Fatalf("SSE parse failed: %+v", toolsSSE)
	}
}
