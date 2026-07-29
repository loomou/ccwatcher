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

// Token usage is read straight off the wire and kept separate per source:
// message_start carries the prompt-side counts (under message.usage),
// message_delta carries the running output count (top-level usage). The two must
// not be merged — a relay can report different figures in each — so each lands in
// its own field and the prompt-side accessor reports message_start's numbers.
func TestSSE_TokenUsage(t *testing.T) {
	s := feedChunks(
		"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1200,\"cache_read_input_tokens\":3000,\"cache_creation_input_tokens\":500,\"output_tokens\":1}}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":48}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if !s.GotUsage() {
		t.Fatalf("expected GotUsage=true")
	}
	if s.UsageSource() != "message_start" {
		t.Errorf("UsageSource = %q, want message_start", s.UsageSource())
	}
	in, cacheRead, cacheCreate := s.PromptTokens()
	if in != 1200 {
		t.Errorf("prompt input = %d, want 1200 (from message_start)", in)
	}
	if cacheRead != 3000 {
		t.Errorf("prompt cacheRead = %d, want 3000", cacheRead)
	}
	if cacheCreate != 500 {
		t.Errorf("prompt cacheCreate = %d, want 500", cacheCreate)
	}
	if s.OutputTokens() != 48 {
		t.Errorf("OutputTokens = %d, want 48 (max across sources)", s.OutputTokens())
	}
	if s.UsageMismatch() {
		t.Errorf("UsageMismatch = true, want false (message_delta carried no prompt counts to disagree)")
	}
}

// When the two usage sources report different prompt-side counts, UsageMismatch
// must fire — this is the fingerprint of a relay rewriting the usage numbers, and
// keeping the sources separate is what makes it detectable at all.
func TestSSE_UsageMismatch(t *testing.T) {
	s := feedChunks(
		"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":0,\"cache_read_input_tokens\":126968,\"output_tokens\":1}}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"input_tokens\":0,\"cache_read_input_tokens\":17441,\"output_tokens\":48}}\n\n",
	)
	if !s.UsageMismatch() {
		t.Fatalf("expected UsageMismatch=true when the two sources disagree on cache_read")
	}
	// The prompt-side accessor must report message_start's number, the one an
	// early-truncated stream could also supply, so records stay comparable.
	_, cacheRead, _ := s.PromptTokens()
	if cacheRead != 126968 {
		t.Errorf("prompt cacheRead = %d, want 126968 (message_start's value)", cacheRead)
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
	if s.OutputTokens() != 90 {
		t.Errorf("OutputTokens = %d, want 90 (max seen before truncation)", s.OutputTokens())
	}
}

// A stream truncated so early only message_start arrived must report its counts
// from message_start — the source that survives an early cut — so a failed record
// is still comparable with the message_start numbers of successful ones.
func TestSSE_UsageStartOnlySurvivesTruncation(t *testing.T) {
	s := feedChunks(
		"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":0,\"cache_read_input_tokens\":102889,\"output_tokens\":1}}}\n\n",
	)
	if !s.GotUsage() {
		t.Fatalf("expected GotUsage=true")
	}
	if s.UsageSource() != "message_start" {
		t.Errorf("UsageSource = %q, want message_start", s.UsageSource())
	}
	_, cacheRead, _ := s.PromptTokens()
	if cacheRead != 102889 {
		t.Errorf("prompt cacheRead = %d, want 102889", cacheRead)
	}
	if s.UsageMismatch() {
		t.Errorf("UsageMismatch = true, want false (only one source present)")
	}
}

// A stream that carries no usage payload must leave GotUsage false so the log
// omits the token fields rather than reporting spurious zeros.
func TestSSE_NoUsage(t *testing.T) {
	s := feedChunks(
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hi\"}}\n\n",
	)
	if s.GotUsage() {
		t.Fatalf("expected GotUsage=false when no usage payload appears")
	}
	if s.UsageSource() != "" {
		t.Errorf("UsageSource = %q, want empty", s.UsageSource())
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
		"forged_stop:dangling_text",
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

// forged_stop:dangling_text: end_turn over text that stops on a dangling marker
// (here a colon) with no tool call to follow. A finished answer lands on terminal
// punctuation or hands off to a tool; a colon is where an upstream truncation was
// reforged into a clean stop.
func TestClassify_ForgedStopDanglingText(t *testing.T) {
	s := feedChunks(
		"event: message_start\ndata: {\"type\":\"message_start\"}\n\n",
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Here are the steps:\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if !s.DanglingText() {
		t.Fatalf("expected DanglingText=true (text ends on a colon)")
	}
	c := &ConnStat{IsStream: true, SSE: s, UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "forged_stop:dangling_text" {
		t.Fatalf("expected forged_stop:dangling_text, got %q", v)
	}
}

// A complete answer ending on terminal punctuation must NOT be flagged: this is
// what keeps dangling-text detection at zero false positives.
func TestClassify_CompleteTextNotDangling(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"All done.\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if s.DanglingText() {
		t.Fatalf("expected DanglingText=false (text ends on a period)")
	}
	c := &ConnStat{IsStream: true, SSE: s, UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "clean_stop:end_turn" {
		t.Fatalf("expected clean_stop:end_turn, got %q", v)
	}
}

// Text that trails off on a dangling marker but hands off to a tool is a normal
// preamble ("Let me check:" → tool call), so it must NOT be flagged. The tool
// call is the deliverable and justifies the pause.
func TestClassify_DanglingTextWithToolIsClean(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Let me check:\"}}\n\n",
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"name\":\"Bash\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"cmd\\\":\\\"ls\\\"}\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if s.DanglingText() {
		t.Fatalf("expected DanglingText=false (a tool call followed the text)")
	}
	c := &ConnStat{IsStream: true, SSE: s, UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "clean_stop:tool_use" {
		t.Fatalf("expected clean_stop:tool_use, got %q", v)
	}
}

// Stream text statistics count runes across all text deltas, tally the deltas,
// count thinking separately, and keep the trailing stretch of answer text. These
// quantify the shape of the response for the log record.
func TestSSE_TextStats(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"mulling\"}}\n\n",
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hello \"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"world\"}}\n\n",
	)
	if s.TextChars != 11 {
		t.Errorf("TextChars = %d, want 11 (\"Hello world\")", s.TextChars)
	}
	if s.TextDeltas != 2 {
		t.Errorf("TextDeltas = %d, want 2", s.TextDeltas)
	}
	if s.ThinkChars != 7 {
		t.Errorf("ThinkChars = %d, want 7 (\"mulling\")", s.ThinkChars)
	}
	if s.TextTail() != "Hello world" {
		t.Errorf("TextTail = %q, want %q", s.TextTail(), "Hello world")
	}
}

// The tail keeps only the last textTailMax runes, counting runes not bytes, so a
// long multibyte answer never bloats the log field.
func TestSSE_TextTailCapped(t *testing.T) {
	long := ""
	for i := 0; i < 500; i++ {
		long += "字"
	}
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\""+long+"\"}}\n\n",
	)
	if got := len([]rune(s.TextTail())); got != textTailMax {
		t.Errorf("TextTail rune length = %d, want %d (capped)", got, textTailMax)
	}
	if s.TextChars != 500 {
		t.Errorf("TextChars = %d, want 500 (full count, not just the tail)", s.TextChars)
	}
}

// A relay that decodes each event into a map and re-encodes it emits the object
// keys in Go's sorted order, re-signs the message id as a UUID, and drops
// stop_sequence from message_delta. Each fingerprint must be captured off the
// wire; none of them may become a verdict.
func TestSSE_FidelityFingerprints(t *testing.T) {
	s := feedChunks(
		// Keys already in alphabetical order, id a UUID, no msg_ prefix.
		"event: message_start\ndata: {\"message\":{\"id\":\"3f2504e0-4f89-41d3-9a0c-0305e82c3301\",\"role\":\"assistant\",\"type\":\"message\"},\"type\":\"message_start\"}\n\n",
		// A real answer, so the stream classifies as a clean stop and the red-line
		// check below tests that the fingerprints alone don't turn it into a disconnect.
		"event: content_block_delta\ndata: {\"delta\":{\"text\":\"All done.\",\"type\":\"text_delta\"},\"index\":0,\"type\":\"content_block_delta\"}\n\n",
		// message_delta whose delta lacks stop_sequence entirely.
		"event: message_delta\ndata: {\"delta\":{\"stop_reason\":\"end_turn\"},\"type\":\"message_delta\",\"usage\":{\"output_tokens\":5}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if s.IDShape != "uuid" {
		t.Errorf("IDShape = %q, want uuid", s.IDShape)
	}
	if !s.MissingStopSeq {
		t.Errorf("MissingStopSeq = false, want true (delta lacked stop_sequence)")
	}
	if !s.KeysAlphabetical() {
		t.Errorf("KeysAlphabetical = false, want true (every object's keys were sorted)")
	}
	if s.SawPing {
		t.Errorf("SawPing = true, want false (no ping event)")
	}
	if !s.RelayRewrites() {
		t.Errorf("RelayRewrites = false, want true (multiple fingerprints fired)")
	}
	// THE RED LINE: fidelity fingerprints describe the relay, not this stream's
	// outcome, so a clean stream with every fingerprint set must still classify as
	// a clean stop — never as a disconnect.
	c := &ConnStat{IsStream: true, SSE: s, UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "clean_stop:end_turn" {
		t.Fatalf("fidelity fingerprints must not change the verdict; got %q, want clean_stop:end_turn", v)
	}
}

// A byte-for-byte forwarder preserves Anthropic's key order and msg_ ids, so an
// out-of-order object clears KeysAlphabetical and a msg_ id reads as "anthropic".
// This is what keeps the fidelity note from firing on an honest relay.
func TestSSE_FidelityHonestRelay(t *testing.T) {
	s := feedChunks(
		// "type" before "message" — not alphabetical; id in Anthropic's msg_ form.
		"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_01AbCdEf\",\"type\":\"message\"}}\n\n",
		// A real delta carries stop_sequence (null when unused).
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":5}}\n\n",
		"event: ping\ndata: {\"type\":\"ping\"}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if s.IDShape != "anthropic" {
		t.Errorf("IDShape = %q, want anthropic", s.IDShape)
	}
	if s.MissingStopSeq {
		t.Errorf("MissingStopSeq = true, want false (delta carried stop_sequence)")
	}
	if s.KeysAlphabetical() {
		t.Errorf("KeysAlphabetical = true, want false (a top-level object was out of order)")
	}
	if !s.SawPing {
		t.Errorf("SawPing = false, want true (a ping event arrived)")
	}
	if s.RelayRewrites() {
		t.Errorf("RelayRewrites = true, want false (no fingerprint fired)")
	}
}

// KeysAlphabetical needs at least one object with two or more keys to tell order
// at all. A stream of single-key objects leaves it false rather than falsely
// asserting the relay re-serialized.
func TestSSE_KeysAlphabeticalNeedsTwoKeys(t *testing.T) {
	s := feedChunks(
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if s.KeysAlphabetical() {
		t.Errorf("KeysAlphabetical = true, want false (no multi-key object to judge)")
	}
}

// The decisive echo case (log lines 37/252): the model writes its own preamble,
// then a literal "user" role marker, then a fabricated "Tool results:" block. A
// relay flattened the transcript and never set a role-boundary stop sequence, so
// the model continued past its own turn. EchoSuspected must fire — and the
// verdict must stay a clean stop.
func TestSSE_EchoSuspected_RoleMarkerAndEnvelope(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Let me run the tests.\\n\\nuser\\nTool results:\\n\\n[Bash] ok  ccwatcher/internal/diag\\n\\nAll four tests pass.\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if !s.EchoSuspected() {
		t.Fatalf("expected EchoSuspected=true (literal user marker + Tool results: envelope)")
	}
	// THE RED LINE: echo detection describes what the model wrote, not how the
	// stream ended. A forged tool echo still closes clean, so the verdict must be
	// clean_stop:end_turn — never a disconnect.
	c := &ConnStat{IsStream: true, SSE: s, UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "clean_stop:end_turn" {
		t.Fatalf("echo detection must not change the verdict; got %q, want clean_stop:end_turn", v)
	}
}

// The envelope@0 case (log lines 395/431): the whole answer is a fabricated tool
// result, starting on the "Tool results:" header with no preamble at all.
func TestSSE_EchoSuspected_EnvelopeAtStart(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Tool results:\\n\\n[Read] 244\\n245\\tsome source line\\n\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if !s.EchoSuspected() {
		t.Fatalf("expected EchoSuspected=true (Tool results: header at the very start)")
	}
}

// A tool tag paired with a line-numbered echo is the shape of a reproduced Read
// result even without a "Tool results:" header. The two together fire; see the
// negative test below for why the tag alone must not.
func TestSSE_EchoSuspected_ToolTagPlusLineNumbers(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"[Read] report.go\\n118\\tthe client hung up\\n119\\tbefore the server finished\\n\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if !s.EchoSuspected() {
		t.Fatalf("expected EchoSuspected=true (tool tag corroborated by line-numbered echo)")
	}
}

// A genuine tool_use turn is the normal case: it carries the envelope-looking
// content in real tool_use blocks, and ToolOrder is non-empty, so EchoSuspected
// must never fire — otherwise it would flag every healthy tool call.
func TestSSE_EchoSuspected_RealToolCallIsClean(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Let me read the file.\"}}\n\n",
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"name\":\"Read\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"x\\\"}\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if s.EchoSuspected() {
		t.Fatalf("expected EchoSuspected=false (a real tool_use turn must never be flagged)")
	}
}

// Prose that merely mentions a bracketed tool name, with no line-numbered echo
// and no envelope header, must NOT fire: the tool tag alone is too weak. This is
// what keeps echo detection's false-positive rate near zero.
func TestSSE_EchoSuspected_ToolTagAloneIsClean(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Run the [Bash] step first, then check the output looks right.\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if s.EchoSuspected() {
		t.Fatalf("expected EchoSuspected=false (a bracketed tool tag alone is too weak to flag)")
	}
}

// An ordinary answer with none of the fingerprints must stay clean.
func TestSSE_EchoSuspected_PlainAnswerIsClean(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"The bug was a missing nil check. I fixed it and the tests pass.\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if s.EchoSuspected() {
		t.Fatalf("expected EchoSuspected=false (ordinary answer, no envelope)")
	}
}

// The word "user" inside a normal sentence is not a role marker: only a line that
// is exactly "user"/"assistant" after trimming counts, so ordinary prose that
// happens to contain the word must not fire.
func TestSSE_EchoSuspected_WordUserInProseIsClean(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"The user asked for pagination, so I added a limit parameter.\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if s.EchoSuspected() {
		t.Fatalf("expected EchoSuspected=false (\"user\" as a word, not a role marker line)")
	}
}

// StreamWindowMS is duration minus TTFB — the time the body actually spent
// streaming. A genuine progressive stream spends most of its wall time here.
func TestConnStat_StreamWindowMS(t *testing.T) {
	c := &ConnStat{TTFBMS: 300, DurationMS: 5300}
	if w := c.StreamWindowMS(); w != 5000 {
		t.Fatalf("StreamWindowMS = %d, want 5000", w)
	}
}

// A missing or inverted timestamp yields 0, never a negative window.
func TestConnStat_StreamWindowMS_Missing(t *testing.T) {
	for _, c := range []*ConnStat{
		{TTFBMS: 0, DurationMS: 5000},  // never got a first byte
		{TTFBMS: 300, DurationMS: 0},   // never finished
		{TTFBMS: 500, DurationMS: 300}, // inverted (clock skew / rounding)
	} {
		if w := c.StreamWindowMS(); w != 0 {
			t.Errorf("StreamWindowMS(%+v) = %d, want 0", c, w)
		}
	}
}

// A sizable body delivered in a sub-200ms window is a buffered fake-stream: the
// relay collected the whole upstream reply and flushed it at once. It is a timing
// tell, never a verdict — the response is complete and correct.
func TestConnStat_BufferedStream(t *testing.T) {
	c := &ConnStat{IsStream: true, BytesDown: 4096, TTFBMS: 900, DurationMS: 950}
	if !c.BufferedStream() {
		t.Fatalf("expected BufferedStream=true (4KB in a 50ms window)")
	}
}

// A progressive stream (a wide window) must not be flagged, however large.
func TestConnStat_BufferedStream_ProgressiveIsClean(t *testing.T) {
	c := &ConnStat{IsStream: true, BytesDown: 40960, TTFBMS: 300, DurationMS: 8300}
	if c.BufferedStream() {
		t.Fatalf("expected BufferedStream=false (40KB streamed over 8s)")
	}
}

// A tiny body in a short window is normal (a single read), so the byte floor
// keeps it from tripping. This is what keeps false positives down.
func TestConnStat_BufferedStream_TinyBodyIsClean(t *testing.T) {
	c := &ConnStat{IsStream: true, BytesDown: 200, TTFBMS: 900, DurationMS: 950}
	if c.BufferedStream() {
		t.Fatalf("expected BufferedStream=false (200 bytes is under the floor)")
	}
}

// THE RED LINE: a buffered fake-stream is a timing observation, not a disconnect.
// A stream that buffered but closed clean must still classify as a clean stop.
func TestConnStat_BufferedStreamNotAVerdict(t *testing.T) {
	s := feedChunks(
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"All done.\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	c := &ConnStat{IsStream: true, SSE: s, BytesDown: 4096, TTFBMS: 900, DurationMS: 950,
		UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if !c.BufferedStream() {
		t.Fatalf("expected BufferedStream=true for this fixture")
	}
	if v := c.Classify(); v != "clean_stop:end_turn" {
		t.Fatalf("buffered timing must not change the verdict; got %q, want clean_stop:end_turn", v)
	}
}

// A clean end_turn with a real but very short answer and no tool call is a weak
// signal. ShortAnswer must fire so the report can correlate it — but it must never
// change the verdict, which stays a clean stop.
func TestSSE_ShortAnswer(t *testing.T) {
	s := feedChunks(
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Done.\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":5}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if !s.ShortAnswer() {
		t.Fatalf("expected ShortAnswer=true (5 output tokens, clean end_turn, no tool)")
	}
	// THE RED LINE: a short answer is a weak signal, not a disconnect.
	c := &ConnStat{IsStream: true, SSE: s, UpstrEnded: true, ClosedBy: "server", Reason: "upstream_end"}
	if v := c.Classify(); v != "clean_stop:end_turn" {
		t.Fatalf("short answer must not change the verdict; got %q, want clean_stop:end_turn", v)
	}
}

// A long answer is not short, however it ended.
func TestSSE_ShortAnswer_LongIsClean(t *testing.T) {
	s := feedChunks(
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"a real answer\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":250}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if s.ShortAnswer() {
		t.Fatalf("expected ShortAnswer=false (250 output tokens)")
	}
}

// A tool call is real work, not a terse reply, so a short-token tool_use turn is
// never a short answer — this keeps the signal off every quick tool call.
func TestSSE_ShortAnswer_ToolCallIsClean(t *testing.T) {
	s := feedChunks(
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"name\":\"Bash\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"cmd\\\":\\\"ls\\\"}\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":8}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if s.ShortAnswer() {
		t.Fatalf("expected ShortAnswer=false (a tool call is not a terse answer)")
	}
}

// With no usage payload the output count is unknown, so length says nothing and
// ShortAnswer must stay false rather than firing on a zero it can't trust.
func TestSSE_ShortAnswer_NoUsageIsClean(t *testing.T) {
	s := feedChunks(
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"Done.\"}}\n\n",
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n",
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
	)
	if s.ShortAnswer() {
		t.Fatalf("expected ShortAnswer=false (no usage, output count unknown)")
	}
}
