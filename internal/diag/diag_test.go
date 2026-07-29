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
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if !s.GotStop {
		t.Fatalf("expected GotStop=true")
	}
	if !s.GotText {
		t.Fatalf("expected GotText=true (text_delta carried real answer)")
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

// Token usage is read straight off the wire: message_start carries the input and
// cache counts (under message.usage), message_delta carries the running output
// count (top-level usage). Both must land in the right fields.
func TestSSE_TokenUsage(t *testing.T) {
	s := feedChunks(
		"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1200,\"cache_read_input_tokens\":3000,\"cache_creation_input_tokens\":500,\"output_tokens\":1}}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":48}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if !s.GotUsage {
		t.Fatalf("expected GotUsage=true")
	}
	if s.InputTokens != 1200 {
		t.Errorf("InputTokens = %d, want 1200", s.InputTokens)
	}
	if s.OutputTokens != 48 {
		t.Errorf("OutputTokens = %d, want 48 (final delta value)", s.OutputTokens)
	}
	if s.CacheReadTokens != 3000 {
		t.Errorf("CacheReadTokens = %d, want 3000", s.CacheReadTokens)
	}
	if s.CacheCreateTokens != 500 {
		t.Errorf("CacheCreateTokens = %d, want 500", s.CacheCreateTokens)
	}
}

// A stream truncated after some deltas still reports the largest output count it
// acknowledged before the cut, not zero.
func TestSSE_TokenUsageTruncatedKeepsMax(t *testing.T) {
	s := feedChunks(
		"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":100,\"output_tokens\":1}}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":40}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":90}}\n\n",
	)
	if s.OutputTokens != 90 {
		t.Errorf("OutputTokens = %d, want 90 (max seen before truncation)", s.OutputTokens)
	}
}

// A stream that carries no usage payload must leave GotUsage false so the log
// omits the token fields rather than reporting spurious zeros.
func TestSSE_NoUsage(t *testing.T) {
	s := feedChunks(
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"hi\"}}\n\n",
	)
	if s.GotUsage {
		t.Fatalf("expected GotUsage=false when no usage payload appears")
	}
}

// ParseCountTokens pulls input_tokens out of the plain JSON body of a
// count_tokens response; a non-JSON or field-less body reads as 0 (no count).
func TestParseCountTokens(t *testing.T) {
	if n := ParseCountTokens(`{"input_tokens": 12345}`); n != 12345 {
		t.Errorf("ParseCountTokens = %d, want 12345", n)
	}
	if n := ParseCountTokens(`{"type":"error","error":{"type":"overloaded_error"}}`); n != 0 {
		t.Errorf("ParseCountTokens on error body = %d, want 0", n)
	}
	if n := ParseCountTokens(`not json`); n != 0 {
		t.Errorf("ParseCountTokens on garbage = %d, want 0", n)
	}
}

// The regression this feature exists to fix: a count_tokens request is a plain
// request/response, not a stream. It must never be classified as a 断流 for
// lacking a message_stop it was never going to send.
func TestClassify_CountTokensNotTruncated(t *testing.T) {
	// Clean case: upstream returned the whole body and we parsed a count.
	c := &ConnStat{
		IsCountTokens: true, CountTokens: 12345,
		UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end",
	}
	if v := c.Classify(); v != "count_tokens_ok" {
		t.Fatalf("expected count_tokens_ok, got %q", v)
	}
	// An HTTP error on the count_tokens endpoint is still a hard error.
	c = &ConnStat{IsCountTokens: true, Status: 429, ClosedBy: "server"}
	if v := c.Classify(); v != "http_error:429" {
		t.Fatalf("expected http_error:429, got %q", v)
	}
}

// stop_no_answer: a forged completion. The relay sent a clean
// message_stop+end_turn after shipping only "thinking" — no answer text, no
// tool call. A stop_reason alone says "clean"; the empty payload says otherwise.
func TestClassify_StopNoAnswer(t *testing.T) {
	s := feedChunks(
		"event: message_start\ndata: {\"type\":\"message_start\"}\n\n",
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"hmm...\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if !s.GotThinking {
		t.Fatalf("expected GotThinking=true")
	}
	if s.GotText {
		t.Fatalf("expected GotText=false (only thinking was sent)")
	}
	if s.HasAnswer() {
		t.Fatalf("expected HasAnswer=false (no text, no tool call)")
	}
	c := &ConnStat{IsStream: true, SSE: s, UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "stop_no_answer" {
		t.Fatalf("expected stop_no_answer, got %q", v)
	}
}

// A clean end_turn that carried a tool call (but no text) is a real answer:
// the tool call is the deliverable, so it must NOT be flagged stop_no_answer.
func TestClassify_ToolCallCountsAsAnswer(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"name\":\"Bash\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"cmd\\\":\\\"ls\\\"}\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if !s.HasAnswer() {
		t.Fatalf("expected HasAnswer=true (a tool call was delivered)")
	}
	c := &ConnStat{IsStream: true, SSE: s, UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "clean_stop:tool_use" {
		t.Fatalf("expected clean_stop:tool_use, got %q", v)
	}
}

// tool_args_incomplete: a mangled tool stream. A tool call arrived with
// non-empty arguments that don't parse as JSON — the relay split or truncated
// the argument stream, so the client can't run the tool with the intended input.
func TestClassify_ToolArgsIncomplete(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"name\":\"Write\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"a.txt\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if !s.AnyToolArgsInvalid() {
		t.Fatalf("expected AnyToolArgsInvalid=true (partial JSON args)")
	}
	c := &ConnStat{IsStream: true, SSE: s, UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "tool_args_incomplete" {
		t.Fatalf("expected tool_args_incomplete, got %q", v)
	}
}

// A tool call with well-formed arguments must not be flagged as incomplete.
func TestClassify_ToolArgsValidIsClean(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"name\":\"Write\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"a.txt\\\"}\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if s.AnyToolArgsInvalid() {
		t.Fatalf("expected AnyToolArgsInvalid=false (args are valid JSON)")
	}
	c := &ConnStat{IsStream: true, SSE: s, UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "clean_stop:tool_use" {
		t.Fatalf("expected clean_stop:tool_use, got %q", v)
	}
}

// tool_use_no_tool: a stream that claims it stopped to call a tool but never
// sent a tool_use block contradicts itself — no legitimate stream does this, so
// it is a stronger forgery signal than a missing answer on end_turn.
func TestClassify_ToolUseNoTool(t *testing.T) {
	s := feedChunks(
		"event: message_start\ndata: {\"type\":\"message_start\"}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	c := &ConnStat{IsStream: true, SSE: s, UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "tool_use_no_tool" {
		t.Fatalf("expected tool_use_no_tool, got %q", v)
	}
}

// tool_args_empty: the tool was named but its arguments never arrived. Weaker
// than tool_args_incomplete (a few no-argument tools legitimately take {}), but
// it must not be reported as a clean stop.
func TestClassify_ToolArgsEmpty(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"name\":\"Bash\",\"input\":{}}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if !s.AnyToolArgsEmpty() {
		t.Fatalf("expected AnyToolArgsEmpty=true")
	}
	c := &ConnStat{IsStream: true, SSE: s, UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "tool_args_empty" {
		t.Fatalf("expected tool_args_empty, got %q", v)
	}
}

// An unnamed tool block carries no tool to judge, so empty args there must not
// trip the empty-args check.
func TestSSE_AnyToolArgsEmptySkipsUnnamed(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\"}}\n\n",
	)
	if s.AnyToolArgsEmpty() {
		t.Fatalf("expected AnyToolArgsEmpty=false for an unnamed tool block")
	}
}

// stop_no_reason: message_stop arrived but no stop_reason ever did. A real
// Anthropic stream always carries one, so the terminator outlived the metadata
// that explains it — previously this fell through to a bare, unexplained code.
func TestClassify_StopWithoutReason(t *testing.T) {
	s := feedChunks(
		"event: message_start\ndata: {\"type\":\"message_start\"}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	c := &ConnStat{IsStream: true, SSE: s, UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "stop_no_reason" {
		t.Fatalf("expected stop_no_reason, got %q", v)
	}
}

// A non-streaming /v1/messages call returns one plain JSON body and never sends
// message_stop. Judging it by stream shape reported every successful call as a
// truncation, so it gets its own verdict.
func TestClassify_NonStreamOK(t *testing.T) {
	c := &ConnStat{IsNonStream: true, Status: 200, UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "non_stream_ok" {
		t.Fatalf("expected non_stream_ok, got %q", v)
	}
}

// A non-streaming response cut off before the body finished is a real failure.
func TestClassify_NonStreamIncomplete(t *testing.T) {
	c := &ConnStat{IsNonStream: true, Status: 200, ClosedBy: "server", Reason: "upstream_error"}
	if v := c.Classify(); v != "non_stream_incomplete" {
		t.Fatalf("expected non_stream_incomplete, got %q", v)
	}
}

// Every verdict Classify can produce must render with a label and a cause, so no
// real 断流 can surface in the log as a bare code with no explanation.
func TestVerdictZH_AllVerdictsExplained(t *testing.T) {
	codes := []string{
		"clean_stop:end_turn", "clean_stop:max_tokens", "stop_no_answer",
		"tool_args_incomplete", "tool_use_no_tool", "tool_args_empty",
		"stop_no_reason", "non_stream_ok", "non_stream_incomplete",
		"count_tokens_ok", "count_tokens_incomplete", "truncated_no_stop",
		"stalled_then_close", "stalled_then_reset", "server_reset", "timeout",
		"sse_error:overloaded_error", "http_error:429", "client_closed_first",
		"upstream_error", "upstream_end", "client_write_error", "unknown",
	}
	for _, code := range codes {
		icon, label, cause := VerdictZH(code)
		if icon == "" || label == "" || cause == "" {
			t.Errorf("VerdictZH(%q) = (%q, %q, %q); every verdict needs an icon, label and cause",
				code, icon, label, cause)
		}
		if label == code {
			t.Errorf("VerdictZH(%q) fell through to the default branch (label is the raw code)", code)
		}
	}
}
