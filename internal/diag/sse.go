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

	// Token usage, read straight off the wire. message_start carries the input
	// counts (and an initial output count); message_delta carries the running
	// output count, whose last value is the final total. We keep the max output
	// seen so a late-truncated stream still reports the most it acknowledged.
	InputTokens       int
	OutputTokens      int
	CacheReadTokens   int
	CacheCreateTokens int
	GotUsage          bool

	// Content-block presence, tracked to tell a real answer from an empty one. A
	// relay that mis-reads the upstream stream can forge a clean message_stop after
	// shipping only "thinking" and no actual answer text.
	// GotText means a text content block carried non-whitespace text; GotThinking
	// means a thinking/reasoning block carried content. HasAnswer() combines text
	// with tool calls to decide whether the turn actually delivered anything.
	GotText     bool
	GotThinking bool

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
					if txt, _ := cb["text"].(string); strings.TrimSpace(txt) != "" {
						s.GotText = true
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
					if txt, _ := d["text"].(string); strings.TrimSpace(txt) != "" {
						s.GotText = true
					}
				case "thinking_delta", "signature_delta":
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

// extractUsage reads token counts off a stream event. Anthropic puts them in two
// places: message_start carries them under "message.usage" (input, cache, and an
// initial output count), while each message_delta carries a top-level "usage" with
// the running output_tokens. We take input/cache counts as they first appear and
// keep the largest output_tokens seen, so the final total survives even if the
// stream is truncated after the last delta.
func (s *SSEState) extractUsage(j map[string]any) {
	u, ok := j["usage"].(map[string]any)
	if !ok {
		if m, ok := j["message"].(map[string]any); ok {
			u, _ = m["usage"].(map[string]any)
		}
	}
	if u == nil {
		return
	}
	s.GotUsage = true
	if v := toInt(u["input_tokens"]); v > 0 {
		s.InputTokens = v
	}
	if v := toInt(u["cache_read_input_tokens"]); v > 0 {
		s.CacheReadTokens = v
	}
	if v := toInt(u["cache_creation_input_tokens"]); v > 0 {
		s.CacheCreateTokens = v
	}
	if v := toInt(u["output_tokens"]); v > s.OutputTokens {
		s.OutputTokens = v
	}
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

// TokenSummary returns a compact, human-readable token-usage string for the log
// line, e.g. "输入1200 输出48 缓存读3000". Only non-zero counts are shown. Empty
// string means the stream carried no usage (no token counts to report).
func (s *SSEState) TokenSummary() string {
	if !s.GotUsage {
		return ""
	}
	parts := make([]string, 0, 4)
	if s.InputTokens > 0 {
		parts = append(parts, fmt.Sprintf("输入%d", s.InputTokens))
	}
	if s.OutputTokens > 0 {
		parts = append(parts, fmt.Sprintf("输出%d", s.OutputTokens))
	}
	if s.CacheReadTokens > 0 {
		parts = append(parts, fmt.Sprintf("缓存读%d", s.CacheReadTokens))
	}
	if s.CacheCreateTokens > 0 {
		parts = append(parts, fmt.Sprintf("缓存写%d", s.CacheCreateTokens))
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
