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
		t, _ := j["type"].(string)
		switch t {
		case "content_block_start":
			// A tool_use block names the tool; record it by its block index.
			if cb, ok := j["content_block"].(map[string]any); ok {
				if bt, _ := cb["type"].(string); bt == "tool_use" {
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
				}
			}
		case "content_block_delta":
			// input_json_delta streams the tool arguments; append to that block.
			if d, ok := j["delta"].(map[string]any); ok {
				if dt, _ := d["type"].(string); dt == "input_json_delta" {
					if pj, ok := d["partial_json"].(string); ok {
						if tc := s.Tools[toInt(j["index"])]; tc != nil {
							tc.args.WriteString(pj)
						}
					}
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
