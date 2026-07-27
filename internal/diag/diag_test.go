package diag

// Unit tests for the diagnostic core: SSE stream parsing and verdict
// classification. These need no network — they pin the exact behavior that
// tells a silent 断流 apart from a clean, complete response.

import "testing"

// feed the parser in arbitrary chunk boundaries to prove framing is robust.
func feedChunks(chunks ...string) *SSEState {
	s := &SSEState{}
	for _, c := range chunks {
		s.Feed(c)
	}
	return s
}

func TestSSE_CleanStop(t *testing.T) {
	s := feedChunks(
		"event: message_start\ndata: {\"type\":\"message_start\"}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"hi\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if !s.GotStop {
		t.Fatalf("expected GotStop=true")
	}
	if s.StopReason != "end_turn" {
		t.Fatalf("expected StopReason=end_turn, got %q", s.StopReason)
	}
	c := &ConnStat{IsStream: true, SSE: s, UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "clean_stop:end_turn" {
		t.Fatalf("expected clean_stop:end_turn, got %q", v)
	}
}

// The signal for the user's problem: stream ended with no message_stop.
func TestSSE_TruncatedNoStop(t *testing.T) {
	s := feedChunks(
		"event: message_start\ndata: {\"type\":\"message_start\"}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"hel\"}}\n\n",
	)
	if s.GotStop {
		t.Fatalf("expected GotStop=false")
	}
	c := &ConnStat{IsStream: true, SSE: s, UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "truncated_no_stop" {
		t.Fatalf("expected truncated_no_stop, got %q", v)
	}
}

// A byte-split mid-line must not lose the event (framing across chunk edges).
func TestSSE_SplitAcrossChunks(t *testing.T) {
	s := feedChunks(
		"event: content_bl",
		"ock_delta\ndata: {\"type\":\"content_block_delta\",\"del",
		"ta\":{\"text\":\"x\"}}\n\n",
	)
	if s.Events != 1 {
		t.Fatalf("expected 1 event across split chunks, got %d", s.Events)
	}
	if s.LastType != "content_block_delta" {
		t.Fatalf("expected LastType=content_block_delta, got %q", s.LastType)
	}
}

func TestSSE_ErrorEvent(t *testing.T) {
	s := feedChunks(
		"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"busy\"}}\n\n",
	)
	c := &ConnStat{IsStream: true, SSE: s, ClosedBy: "server"}
	if v := c.Classify(); v != "sse_error:overloaded_error" {
		t.Fatalf("expected sse_error:overloaded_error, got %q", v)
	}
}

// A non-2xx HTTP status is a hard error and must win over the stream-shape
// checks: even a stream that looks like a clean stop must be reported as an
// http_error when the relay returned e.g. 429/500/502.
func TestClassify_HTTPError(t *testing.T) {
	// 429 with no usable stream: classified purely on status.
	c := &ConnStat{Status: 429, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "http_error:429" {
		t.Fatalf("expected http_error:429, got %q", v)
	}
	// 500 must beat a stream that otherwise carried a clean message_stop.
	s := feedChunks(
		"event: message_stop\ndata: {\"type\":\"message_stop\",\"stop_reason\":\"end_turn\"}\n\n",
	)
	s.StopReason = "end_turn"
	c = &ConnStat{Status: 500, IsStream: true, SSE: s, UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "http_error:500" {
		t.Fatalf("expected http_error:500 to win over clean stop, got %q", v)
	}
}

// Tool calls must be tracked by block index: the name arrives in
// content_block_start and the arguments stream as input_json_delta chunks.
// One tool has streamed args (not empty); the other never gets args (empty).
func TestSSE_ToolTracking(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"name\":\"Bash\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"command\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"\\\":\\\"ls\\\"}\"}}\n\n",
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"name\":\"Read\"}}\n\n",
	)
	if got := s.ToolSummary(); got != "Bash(有参数), Read(无参数)" {
		t.Fatalf("unexpected ToolSummary: %q", got)
	}
	if list := s.ToolList(); len(list) != 2 {
		t.Fatalf("expected ToolList len 2, got %d", len(list))
	}
}

// A tool_use block that carries its full input inline at start (no deltas)
// must still count as having arguments.
func TestSSE_ToolInlineInput(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"name\":\"Glob\",\"input\":{\"pattern\":\"*.go\"}}}\n\n",
	)
	if got := s.ToolSummary(); got != "Glob(有参数)" {
		t.Fatalf("expected inline input to count as non-empty, got summary %q", got)
	}
}

func TestClassify_ServerReset(t *testing.T) {
	c := &ConnStat{IsStream: true, SSE: &SSEState{}, ClosedBy: "server", ErrStr: "connection reset by peer"}
	if v := c.Classify(); v != "server_reset" {
		t.Fatalf("expected server_reset, got %q", v)
	}
}

func TestClassify_StalledThenClose(t *testing.T) {
	c := &ConnStat{
		IsStream: true, SSE: &SSEState{Events: 3, LastType: "content_block_delta"},
		UpstrEnded: true, ClosedBy: "server",
		Stalls: []map[string]int64{{"atMs": 1000, "idleMs": 15000}},
	}
	if v := c.Classify(); v != "stalled_then_close" {
		t.Fatalf("expected stalled_then_close, got %q", v)
	}
}

func TestClassify_MaxTokensIsClean(t *testing.T) {
	s := feedChunks(
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	c := &ConnStat{IsStream: true, SSE: s, UpstrEnded: true, ClosedBy: "server"}
	if v := c.Classify(); v != "clean_stop:max_tokens" {
		t.Fatalf("expected clean_stop:max_tokens, got %q", v)
	}
}
