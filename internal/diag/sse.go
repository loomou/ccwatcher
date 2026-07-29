package diag

// Server-Sent-Events stream parsing. This is the diagnostic core: it tracks how
// an Anthropic Messages API response stream ends (message_stop = clean) and
// which tool calls it carried, incrementally, across arbitrary chunk boundaries.

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// SSEState tracks how a Server-Sent-Events response stream ends — the decisive
// signal for silent 断流. GotStop+StopReason means a clean, complete response.
// Fields are exported so the proxy can read them when emitting log records.
type SSEState struct {
	Events     int
	LastType   string
	GotStop    bool
	StopReason string
	ErrorType  string
	ErrorMsg   string
	buf        strings.Builder

	// Token usage, read straight off the wire and kept SEPARATE per source event.
	// message_start carries the input/cache counts the upstream reported when the
	// turn began; message_delta carries its own usage alongside the running output
	// count. A relay that rewrites the protocol can report wildly different numbers
	// in the two places, so merging them into one set of fields would make the
	// same field mean different things depending on how far the stream got: a
	// stream that died early would report message_start's numbers while a complete
	// one reported message_delta's. Comparing across records then produces false
	// correlations, so keep both and let the reader choose.
	StartInputTokens       int
	StartOutputTokens      int
	StartCacheReadTokens   int
	StartCacheCreateTokens int
	GotStartUsage          bool

	// From message_delta (the last one seen). Output is kept as the max seen so a
	// late-truncated stream still reports the most the relay acknowledged.
	FinalInputTokens       int
	FinalOutputTokens      int
	FinalCacheReadTokens   int
	FinalCacheCreateTokens int
	GotFinalUsage          bool

	// Content-block presence, tracked to tell a real answer from an empty one. A
	// relay that mis-reads the upstream stream can forge a clean message_stop after
	// shipping only "thinking" and no actual answer text.
	// GotText means a text content block carried non-whitespace text; GotThinking
	// means a thinking/reasoning block carried content. HasAnswer() combines text
	// with tool calls to decide whether the turn actually delivered anything.
	GotText     bool
	GotThinking bool

	// Stream text statistics, accumulated across all text/thinking deltas. These
	// quantify what the turn actually produced — how much answer text, how many
	// deltas it arrived in, how much hidden reasoning — so a log record shows the
	// shape of the response, not just that it ended. TextChars/ThinkChars count
	// runes (not bytes) so multibyte answers read sensibly. TextTail keeps the last
	// stretch of answer text: a stream truncated mid-thought ends on a dangling
	// marker (a colon, comma, "here's the"), the fingerprint Task 2 keys on.
	TextChars   int
	TextDeltas  int
	ThinkChars  int
	textTailBuf []rune

	// tool_use tracking: a content_block_start with type "tool_use" names the
	// tool; its arguments stream in as input_json_delta chunks on the same index.
	// We keep them keyed by block index so we can report, per tool call, the name
	// and whether the accumulated arguments ended up empty.
	Tools     map[int]*ToolCall
	ToolOrder []int
}

// ToolCall records one tool_use block: its name and the arguments accumulated
// from the streamed partial_json chunks.
type ToolCall struct {
	Name string
	args strings.Builder // accumulated partial_json
}

// ArgsEmpty reports whether the tool's accumulated arguments are effectively
// empty ("", "{}", or whitespace) — i.e. the tool was called with no input.
func (t *ToolCall) ArgsEmpty() bool {
	s := strings.TrimSpace(t.args.String())
	return s == "" || s == "{}"
}

// ArgsInvalid reports whether the tool carried non-empty arguments that do not
// parse as JSON — the fingerprint of a relay that split or truncated a tool
// call's argument stream. Empty args are not "invalid" (that is ArgsEmpty's
// job); only a non-empty blob that fails to unmarshal counts.
func (t *ToolCall) ArgsInvalid() bool {
	s := strings.TrimSpace(t.args.String())
	if s == "" || s == "{}" {
		return false
	}
	return !json.Valid([]byte(s))
}

// Args returns the accumulated raw argument text (for tests and diagnostics).
func (t *ToolCall) Args() string { return t.args.String() }

// Feed parses newline-delimited SSE text incrementally.
func (s *SSEState) Feed(text string) {
	s.buf.WriteString(text)
	all := s.buf.String()
	for {
		idx := strings.IndexByte(all, '\n')
		if idx < 0 {
			break
		}
		line := strings.TrimRight(all[:idx], "\r")
		all = all[idx+1:]
		s.parseLine(line)
	}
	s.buf.Reset()
	s.buf.WriteString(all)
}

func (s *SSEState) parseLine(line string) {
	switch {
	case strings.HasPrefix(line, "event:"):
		s.Events++
		s.LastType = strings.TrimSpace(line[6:])
		if s.LastType == "message_stop" {
			s.GotStop = true
		}
	case strings.HasPrefix(line, "data:"):
		d := strings.TrimSpace(line[5:])
		if d == "" || d == "[DONE]" {
			return
		}
		var j map[string]any
		if err := json.Unmarshal([]byte(d), &j); err != nil {
			return
		}
		if sr := extractStopReason(j); sr != "" {
			s.StopReason = sr
		}
		s.extractUsage(j)
		t, _ := j["type"].(string)
		switch t {
		case "content_block_start":
			if cb, ok := j["content_block"].(map[string]any); ok {
				switch bt, _ := cb["type"].(string); bt {
				case "tool_use":
					// A tool_use block names the tool; record it by its block index.
					idx := toInt(j["index"])
					name, _ := cb["name"].(string)
					tc := &ToolCall{Name: name}
					// Some responses include the full input inline at start.
					if in, ok := cb["input"].(map[string]any); ok && len(in) > 0 {
						if b, err := json.Marshal(in); err == nil {
							tc.args.Write(b)
						}
					}
					if s.Tools == nil {
						s.Tools = map[int]*ToolCall{}
					}
					s.Tools[idx] = tc
					s.ToolOrder = append(s.ToolOrder, idx)
				case "text":
					// A text block may carry its opening text inline at start.
					if txt, _ := cb["text"].(string); txt != "" {
						if strings.TrimSpace(txt) != "" {
							s.GotText = true
						}
						s.addText(txt)
					}
				case "thinking", "redacted_thinking":
					s.GotThinking = true
				}
			}
		case "content_block_delta":
			if d, ok := j["delta"].(map[string]any); ok {
				switch dt, _ := d["type"].(string); dt {
				case "input_json_delta":
					// Streams the tool arguments; append to that block.
					if pj, ok := d["partial_json"].(string); ok {
						if tc := s.Tools[toInt(j["index"])]; tc != nil {
							tc.args.WriteString(pj)
						}
					}
				case "text_delta":
					// Real answer text. Non-whitespace means the turn delivered content.
					if txt, _ := d["text"].(string); txt != "" {
						if strings.TrimSpace(txt) != "" {
							s.GotText = true
						}
						s.addText(txt)
					}
				case "thinking_delta":
					s.GotThinking = true
					if txt, _ := d["thinking"].(string); txt != "" {
						s.ThinkChars += len([]rune(txt))
					}
				case "signature_delta":
					s.GotThinking = true
				}
			}
		}
		if t == "message_stop" {
			s.GotStop = true
		} else if t == "error" {
			s.ErrorType = "error"
			if e, ok := j["error"].(map[string]any); ok {
				if et, ok := e["type"].(string); ok {
					s.ErrorType = et
				}
				if em, ok := e["message"].(string); ok {
					s.ErrorMsg = em
				}
			}
		}
	}
}

// extractStopReason finds stop_reason wherever it lives: top level, in delta,
// or in message.
func extractStopReason(j map[string]any) string {
	if sr, ok := j["stop_reason"].(string); ok && sr != "" {
		return sr
	}
	if d, ok := j["delta"].(map[string]any); ok {
		if sr, ok := d["stop_reason"].(string); ok && sr != "" {
			return sr
		}
	}
	if m, ok := j["message"].(map[string]any); ok {
		if sr, ok := m["stop_reason"].(string); ok && sr != "" {
			return sr
		}
	}
	return ""
}

// extractUsage reads token counts off a stream event, keeping the two sources
// apart. Anthropic puts usage in two places: message_start carries it nested
// under "message.usage", while each message_delta carries a top-level "usage".
// Where the object was found is what identifies the source, so we route on that
// rather than on the event type string.
//
// The two must not be merged. A relay that rewrites the protocol can report very
// different numbers in each place; folding them into one field would make that
// field mean "message_start's count" for a stream that died early and
// "message_delta's count" for one that completed, which silently breaks any
// comparison across records.
func (s *SSEState) extractUsage(j map[string]any) {
	if u, ok := j["usage"].(map[string]any); ok {
		s.GotFinalUsage = true
		if v := toInt(u["input_tokens"]); v > 0 {
			s.FinalInputTokens = v
		}
		if v := toInt(u["cache_read_input_tokens"]); v > 0 {
			s.FinalCacheReadTokens = v
		}
		if v := toInt(u["cache_creation_input_tokens"]); v > 0 {
			s.FinalCacheCreateTokens = v
		}
		// output_tokens is cumulative across deltas; keep the largest so a stream
		// truncated after the last delta still reports the most it acknowledged.
		if v := toInt(u["output_tokens"]); v > s.FinalOutputTokens {
			s.FinalOutputTokens = v
		}
		return
	}
	m, ok := j["message"].(map[string]any)
	if !ok {
		return
	}
	u, ok := m["usage"].(map[string]any)
	if !ok {
		return
	}
	s.GotStartUsage = true
	if v := toInt(u["input_tokens"]); v > 0 {
		s.StartInputTokens = v
	}
	if v := toInt(u["cache_read_input_tokens"]); v > 0 {
		s.StartCacheReadTokens = v
	}
	if v := toInt(u["cache_creation_input_tokens"]); v > 0 {
		s.StartCacheCreateTokens = v
	}
	if v := toInt(u["output_tokens"]); v > s.StartOutputTokens {
		s.StartOutputTokens = v
	}
}

// GotUsage reports whether the stream carried any usage payload at all, from
// either source.
func (s *SSEState) GotUsage() bool { return s.GotStartUsage || s.GotFinalUsage }

// UsageMismatch reports whether the two usage sources disagree on the input and
// cache counts. Both must be present for the comparison to mean anything. A
// transparent relay reports the same prompt-side numbers in both places, so a
// mismatch means the relay is rewriting usage — which makes every number it
// reports, including stop_reason, an assertion rather than an observation.
func (s *SSEState) UsageMismatch() bool {
	if !s.GotStartUsage || !s.GotFinalUsage {
		return false
	}
	return usageFieldDiffers(s.StartInputTokens, s.FinalInputTokens) ||
		usageFieldDiffers(s.StartCacheReadTokens, s.FinalCacheReadTokens) ||
		usageFieldDiffers(s.StartCacheCreateTokens, s.FinalCacheCreateTokens)
}

// usageFieldDiffers reports a genuine disagreement: both sources carried the
// field (non-zero) and the numbers differ. A source that simply omits a field —
// as message_delta routinely does, carrying only output_tokens — leaves it zero
// and is not restating a different value, so that is not a mismatch.
func usageFieldDiffers(start, final int) bool {
	return start > 0 && final > 0 && start != final
}

// ParseCountTokens pulls input_tokens out of a POST /v1/messages/count_tokens
// response body, which is plain JSON like {"input_tokens": 42137} (not an SSE
// stream). This is the number Claude Code uses to decide whether the context is
// full enough to auto-compact, so recording it lets you check the count the relay
// actually returned. Returns 0 if the body isn't the expected shape.
func ParseCountTokens(body string) int {
	var j map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(body)), &j); err != nil {
		return 0
	}
	return toInt(j["input_tokens"])
}

// toInt coerces a JSON number (or numeric string) to int; 0 on failure.
func toInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case string:
		if i, err := strconv.Atoi(n); err == nil {
			return i
		}
	}
	return 0
}

// UsageSource names the event the prompt-side counts came from, so a reader never
// has to guess which one a number belongs to: "message_start", "message_delta",
// or "" when the stream carried no usage. message_start wins when both are present
// because that is what the upstream reported as the turn began — and, crucially,
// it is the one source an early-truncated stream can also supply, which keeps the
// field comparable across successful and failed records.
func (s *SSEState) UsageSource() string {
	switch {
	case s.GotStartUsage:
		return "message_start"
	case s.GotFinalUsage:
		return "message_delta"
	}
	return ""
}

// PromptTokens returns the prompt-side counts from whichever source UsageSource
// names. Never mix these with counts from the other source.
func (s *SSEState) PromptTokens() (in, cacheRead, cacheCreate int) {
	if s.GotStartUsage {
		return s.StartInputTokens, s.StartCacheReadTokens, s.StartCacheCreateTokens
	}
	return s.FinalInputTokens, s.FinalCacheReadTokens, s.FinalCacheCreateTokens
}

// OutputTokens returns the highest output count either source acknowledged. Output
// only grows as the turn streams, so the max is the best estimate of what was
// produced — including when the stream was cut after its last message_delta.
func (s *SSEState) OutputTokens() int {
	if s.FinalOutputTokens > s.StartOutputTokens {
		return s.FinalOutputTokens
	}
	return s.StartOutputTokens
}

// textTailMax caps how many trailing runes of answer text TextTail keeps. Big
// enough to show the last sentence and its ending punctuation, small enough to
// stay a log field rather than a body dump.
const textTailMax = 160

// addText accumulates one chunk of answer text into the running statistics: the
// rune count, the delta tally, and the rolling tail. It keeps only the last
// textTailMax runes of tail so the buffer never grows with the response.
func (s *SSEState) addText(txt string) {
	r := []rune(txt)
	s.TextChars += len(r)
	s.TextDeltas++
	s.textTailBuf = append(s.textTailBuf, r...)
	if len(s.textTailBuf) > textTailMax {
		s.textTailBuf = s.textTailBuf[len(s.textTailBuf)-textTailMax:]
	}
}

// TextTail returns the last stretch of answer text the stream carried, up to
// textTailMax runes. A stream truncated mid-thought ends on a dangling marker (a
// colon, a comma, "here's the"), so the tail is what dangling-text detection
// inspects. Empty when the turn produced no text.
func (s *SSEState) TextTail() string { return string(s.textTailBuf) }

// danglingTail lists the trailing characters that mark answer text cut off
// mid-thought: a clause was opened and never closed. A colon promises a list or
// quote that never came; a comma, dash, or CJK enumeration mark leaves a
// sentence hanging. A completed answer ends on terminal punctuation (. ! ? 。！？),
// a closing bracket or quote, or code — none of which appear here. This set is
// deliberately narrow to keep false positives at zero: ordinary prose almost
// never ends a whole turn on one of these.
const danglingTail = ":：,，、-—([{（【「『"

// DanglingText reports whether the stream's answer text ends on a dangling
// marker with no tool call to justify the pause. This is the fingerprint of a
// relay forging end_turn over an upstream stream that was actually truncated
// mid-sentence: the text stops on a colon or comma — a place no finished answer
// would end — yet the stream claims it completed. Tool calls are excluded
// because a model legitimately ends a text preamble to call a tool, and that
// text may trail off naturally.
func (s *SSEState) DanglingText() bool {
	if !s.GotText || len(s.ToolOrder) > 0 {
		return false
	}
	tail := strings.TrimRight(s.TextTail(), " \t\r\n")
	if tail == "" {
		return false
	}
	last := []rune(tail)
	return strings.ContainsRune(danglingTail, last[len(last)-1])
}

// TokenSummary returns a compact, human-readable token-usage string for the log
// line, e.g. "输入1200 输出48 缓存读3000". Only non-zero counts are shown. Empty
// string means the stream carried no usage (no token counts to report). When the
// two sources disagree the line says so, because then no single number is the
// truth — the relay is reporting different figures in different events.
func (s *SSEState) TokenSummary() string {
	if !s.GotUsage() {
		return ""
	}
	in, cacheRead, cacheCreate := s.PromptTokens()
	parts := make([]string, 0, 5)
	if in > 0 {
		parts = append(parts, fmt.Sprintf("输入%d", in))
	}
	if out := s.OutputTokens(); out > 0 {
		parts = append(parts, fmt.Sprintf("输出%d", out))
	}
	if cacheRead > 0 {
		parts = append(parts, fmt.Sprintf("缓存读%d", cacheRead))
	}
	if cacheCreate > 0 {
		parts = append(parts, fmt.Sprintf("缓存写%d", cacheCreate))
	}
	if s.UsageMismatch() {
		parts = append(parts, "⚠两处计数不一致")
	}
	return strings.Join(parts, " ")
}

// HasAnswer reports whether the stream actually delivered something a client can
// use: real answer text or at least one tool call. Thinking-only does not count.
// A stream that ends "cleanly" (message_stop) but has no answer is the fingerprint
// of a relay forging a completion after mis-reading the upstream stream: it shipped
// the reasoning but dropped the answer, then faked end_turn.
func (s *SSEState) HasAnswer() bool {
	return s.GotText || len(s.ToolOrder) > 0
}

// AnyToolArgsEmpty reports whether any named tool call ended up with empty
// arguments. A tool that was named but received nothing usually means its
// argument stream was dropped; a few no-argument tools legitimately take {},
// which is why this is reported as a weaker signal than AnyToolArgsInvalid.
// Unnamed blocks are skipped: without a name there is no tool to judge.
func (s *SSEState) AnyToolArgsEmpty() bool {
	for _, idx := range s.ToolOrder {
		if tc := s.Tools[idx]; tc != nil && tc.Name != "" && tc.ArgsEmpty() {
			return true
		}
	}
	return false
}

// AnyToolArgsInvalid reports whether any tool call carried non-empty arguments
// that fail to parse as JSON — the fingerprint of a relay that split or truncated
// a tool call's argument stream, leaving the client unable to run the tool with
// the intended input.
func (s *SSEState) AnyToolArgsInvalid() bool {
	for _, idx := range s.ToolOrder {
		if tc := s.Tools[idx]; tc != nil && tc.ArgsInvalid() {
			return true
		}
	}
	return false
}

// ToolSummary returns a compact, human-readable description of the tool calls
// seen in this stream, in the order they started, e.g.
//
//	"Bash(有参数), Read(无参数)"
//
// Empty string means no tool_use blocks appeared.
func (s *SSEState) ToolSummary() string {
	if len(s.ToolOrder) == 0 {
		return ""
	}
	parts := make([]string, 0, len(s.ToolOrder))
	for _, idx := range s.ToolOrder {
		tc := s.Tools[idx]
		if tc == nil {
			continue
		}
		name := tc.Name
		if name == "" {
			name = "?"
		}
		arg := "有参数"
		if tc.ArgsEmpty() {
			arg = "无参数"
		}
		parts = append(parts, fmt.Sprintf("%s(%s)", name, arg))
	}
	return strings.Join(parts, ", ")
}

// ToolList returns the tool calls as structured records for the JSONL log,
// in the order they started. Each entry carries the tool name and whether its
// accumulated arguments were empty.
func (s *SSEState) ToolList() []map[string]any {
	if len(s.ToolOrder) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(s.ToolOrder))
	for _, idx := range s.ToolOrder {
		tc := s.Tools[idx]
		if tc == nil {
			continue
		}
		out = append(out, map[string]any{
			"name":      tc.Name,
			"argsEmpty": tc.ArgsEmpty(),
		})
	}
	return out
}
