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

	// Echo-detection buffer: the head of the answer text, capped at echoScanMax
	// runes. Kept only to scan for the harness-envelope fingerprints that mark the
	// model having transcribed a forged tool result into its own turn — the "user
	// Tool results:" phenomenon (see EchoSuspected). Transient during parsing; only
	// the resulting boolean is ever logged, never the text, so this respects
	// MON_BODY=meta. The head is enough: the flattened-transcript envelope appears
	// at the very start of the turn or right after a short preamble.
	echoHeadBuf []rune

	// tool_use tracking: a content_block_start with type "tool_use" names the
	// tool; its arguments stream in as input_json_delta chunks on the same index.
	// We keep them keyed by block index so we can report, per tool call, the name
	// and whether the accumulated arguments ended up empty.
	Tools     map[int]*ToolCall
	ToolOrder []int

	// Protocol-fidelity fingerprints — session-level tells that the relay unpacks
	// and re-serializes the Anthropic protocol rather than forwarding it byte for
	// byte. A re-serializing relay re-signs message ids, drops fields Anthropic
	// always sends, and emits object keys in Go's map order (alphabetical). These
	// fire on healthy and broken streams ALIKE, so they must never enter the
	// verdict or the suspicious list — a signal that triggers 100% of the time
	// classifies nothing. Their value is one session-level line in --analyze: it
	// tells the user the relay is rewriting the protocol, which is precisely why
	// its stop_reason and usage cannot be trusted as raw upstream signals.
	IDShape        string // message id form: "anthropic" | "uuid" | "other" | ""
	MissingStopSeq bool   // a message_delta arrived whose delta lacked stop_sequence
	SawPing        bool   // the stream carried at least one "event: ping"

	// Key-order tracking backs KeysAlphabetical(). keyOrderChecked records that at
	// least one data object had two or more keys (so order was tellable);
	// keyOrderViolated is set the moment any such object's keys arrived out of
	// ascending byte order. Alphabetical order across every object is the
	// fingerprint of a relay re-serializing via a Go map. A violation flag (not a
	// "sorted" flag) is used so the zero value of a fresh SSEState reads correctly.
	keyOrderChecked  bool
	keyOrderViolated bool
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
		if s.LastType == "ping" {
			s.SawPing = true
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
		s.checkFidelity(d, j, t)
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

// shortOutputTokens is the floor below which a clean end_turn answer is
// suspiciously terse. A genuine "done" reply runs a handful of tokens; a forged
// or degraded completion that a relay substitutes for real work is often just as
// short, so the count alone can't separate them — which is exactly why ShortAnswer
// is a weak signal, never a verdict.
const shortOutputTokens = 40

// ShortAnswer reports whether the turn ended cleanly on end_turn with a real but
// very short answer and no tool call. This is a WEAK signal: a terse reply is
// perfectly normal on its own, so it must never become a verdict or enter the
// suspected list. It earns attention only as corroboration — when a run already
// shows a hard forged-completion signal (stop_no_answer / forged_stop), a cluster
// of short end_turns suggests the relay is degrading completions rather than
// dropping them. Requires a real output count (>0): a stream that carried no usage
// says nothing about length. GotText with no tool is what a clean end_turn is.
func (s *SSEState) ShortAnswer() bool {
	if s.StopReason != "end_turn" || len(s.ToolOrder) > 0 || !s.GotText {
		return false
	}
	out := s.OutputTokens()
	return out > 0 && out < shortOutputTokens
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
	// Keep the head for echo detection, but stop growing once past the cap: the
	// envelope this scans for sits at the start of the turn, so the head is all
	// that matters and an unbounded buffer would defeat the point of not holding
	// the body.
	if len(s.echoHeadBuf) < echoScanMax {
		s.echoHeadBuf = append(s.echoHeadBuf, r...)
		if len(s.echoHeadBuf) > echoScanMax {
			s.echoHeadBuf = s.echoHeadBuf[:echoScanMax]
		}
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

// echoScanMax caps how many leading runes of answer text echoHeadBuf keeps for
// echo detection. The harness-envelope fingerprint sits at the very start of the
// turn (or just after a one-line preamble), so a few hundred runes is plenty;
// keeping it small means the buffer never approaches holding the body.
const echoScanMax = 600

// EchoSuspected reports whether the model transcribed a forged tool result into
// its own answer text — the "user Tool results:" phenomenon. When a relay
// flattens the structured Messages conversation into a plain-text transcript and
// forgets to set a role-boundary stop sequence, the backend model keeps writing
// past its own turn: it emits a literal "user" role marker, then a fabricated
// "Tool results:" block ([Bash]/[Read]/… output, line-numbered file echoes), and
// sometimes swings back into another assistant turn. Claude Code receives a
// plain end_turn with no runnable tool, and the user sees a tool call that
// silently went nowhere.
//
// This is NOT a disconnect and must never enter the verdict or the suspected
// list: the stream genuinely closed clean, and stop_reason=end_turn is correct —
// forging the tool result and ending on end_turn are two faces of the same event.
// It is a session-level annotation only.
//
// The test is deliberately conservative to keep false positives near zero:
//   - the turn made no real tool call (len(ToolOrder) == 0) — a genuine tool_use
//     turn is the normal case and never carries this envelope; and
//   - the head of the answer text shows a harness-envelope fingerprint: a literal
//     "user"/"assistant" role marker on its own line, a "Tool results:" header, or
//     a bracketed tool tag ([Read]/[Bash]/…) paired with a line-numbered echo.
func (s *SSEState) EchoSuspected() bool {
	if !s.GotText || len(s.ToolOrder) > 0 {
		return false
	}
	head := string(s.echoHeadBuf)
	if head == "" {
		return false
	}
	if hasEnvelopeHeader(head) {
		return true
	}
	// A bracketed tool tag alone is weak (an answer may legitimately mention
	// "[Bash]"), so require it to be corroborated by a line-numbered echo — the
	// shape of a Read result the model reproduced rather than actually read.
	return hasToolTag(head) && hasLineNumberedEcho(head)
}

// roleMarkers are the literal transcript role labels a flattened relay leaks. A
// real assistant answer never emits one of these on its own line; their presence
// means the model wrote across a role boundary.
var roleMarkers = []string{"user", "assistant"}

// hasEnvelopeHeader reports whether the text carries the strongest echo tells: a
// "Tool results:" header or a bare role marker ("user"/"assistant") on its own
// line. Both are transcript scaffolding that only appears when the model
// continued a flattened conversation past its own turn.
func hasEnvelopeHeader(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if t == "Tool results:" {
			return true
		}
		for _, m := range roleMarkers {
			if t == m {
				return true
			}
		}
	}
	return false
}

// hasToolTag reports whether any line starts with a bracketed tool tag like
// "[Read]" or "[Bash]" — the label a flattened relay renders in front of a
// tool result. A leading "[Word]" token is the shape; the corroboration in
// EchoSuspected keeps it from firing on prose that merely cites a tool.
func hasToolTag(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if len(t) < 3 || t[0] != '[' {
			continue
		}
		end := strings.IndexByte(t, ']')
		if end < 2 {
			continue
		}
		allLetters := true
		for _, r := range t[1:end] {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
				allLetters = false
				break
			}
		}
		if allLetters {
			return true
		}
	}
	return false
}

// hasLineNumberedEcho reports whether any line begins with a number followed by a
// tab — the "123\t<source>" shape a Read result carries. A model reproducing this
// is reciting a file it never actually opened.
func hasLineNumberedEcho(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		i := 0
		for i < len(line) && line[i] >= '0' && line[i] <= '9' {
			i++
		}
		if i > 0 && i < len(line) && line[i] == '\t' {
			return true
		}
	}
	return false
}

// checkFidelity records the protocol-fidelity fingerprints from one data event:
// the raw JSON string (for key order, which json.Unmarshal into a map discards),
// the parsed object, and its type. None of these become a verdict — they are
// session-level tells that the relay re-serializes the protocol. Called once per
// data line, before any of the parsed fields are consumed.
func (s *SSEState) checkFidelity(raw string, j map[string]any, evType string) {
	// Key order: a byte-for-byte forwarder preserves Anthropic's key order; a relay
	// that decodes into a map and re-encodes emits keys in Go's sorted order. We can
	// only tell on objects with two or more keys, so track whether every such object
	// we have seen was sorted — one unsorted object is enough to clear the flag.
	if order, tellable := topLevelKeyOrder(raw); tellable {
		s.keyOrderChecked = true
		if !keysAscending(order) {
			s.keyOrderViolated = true
		}
	}

	switch evType {
	case "message_start":
		// message id shape: Anthropic ids look like "msg_01AbC..." (a msg_ prefix
		// over a base62 body); a re-signing relay hands out UUIDs. First id wins;
		// later events reuse it.
		if s.IDShape == "" {
			if m, ok := j["message"].(map[string]any); ok {
				if id, ok := m["id"].(string); ok && id != "" {
					s.IDShape = idShape(id)
				}
			}
		}
	case "message_delta":
		// A real Anthropic message_delta always carries delta.stop_sequence (null
		// when unused); a synthesized one omits the key entirely. Absence — not a
		// null value — is the tell, so probe the key's presence.
		if d, ok := j["delta"].(map[string]any); ok {
			if _, present := d["stop_sequence"]; !present {
				s.MissingStopSeq = true
			}
		}
	}
}

// KeysAlphabetical reports whether every multi-key data object in the stream
// arrived with its keys in ascending byte order — the fingerprint of a relay that
// decoded each event into a map and re-encoded it (Go sorts map keys on encode).
// False when no object had enough keys to tell, or any object's keys were
// out of order (which a byte-for-byte forwarder of Anthropic's output would show).
func (s *SSEState) KeysAlphabetical() bool { return s.keyOrderChecked && !s.keyOrderViolated }

// idShape classifies a message id into "anthropic" (msg_ prefix), "uuid"
// (8-4-4-4-12 hex), or "other". The relay in view re-signs every id as a UUID,
// so this cheaply flags that ids are not the upstream's own.
func idShape(id string) string {
	if strings.HasPrefix(id, "msg_") {
		return "anthropic"
	}
	if isUUID(id) {
		return "uuid"
	}
	return "other"
}

// isUUID reports whether s is a canonical 8-4-4-4-12 hex UUID (case-insensitive),
// with or without a "uuid:"-style prefix stripped by the caller.
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, r := range s {
		switch i {
		case 8, 13, 18, 23:
			if r != '-' {
				return false
			}
		default:
			if !isHexDigit(r) {
				return false
			}
		}
	}
	return true
}

func isHexDigit(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

// topLevelKeyOrder extracts the order of the top-level object keys straight from
// the raw JSON text, without unmarshaling (which would discard order). It returns
// the keys as they appear and whether the order is tellable at all (two or more
// keys in a well-formed object). It is a lightweight scanner, not a full parser:
// it walks the top level tracking string/escape and nesting depth, collecting the
// key of each depth-1 "key": pair. Malformed input yields tellable=false, so a
// parse it can't follow simply opts out rather than misreporting.
func topLevelKeyOrder(raw string) (keys []string, tellable bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) < 2 || raw[0] != '{' {
		return nil, false
	}
	depth := 0
	inStr := false
	esc := false
	var cur strings.Builder
	curValid := false
	expectKey := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inStr {
			if esc {
				esc = false
				cur.WriteByte(c)
				continue
			}
			switch c {
			case '\\':
				esc = true
			case '"':
				inStr = false
			default:
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
			if depth == 1 && expectKey {
				cur.Reset()
				curValid = true
			}
		case '{', '[':
			depth++
			if c == '{' && depth == 1 {
				expectKey = true
			}
		case '}', ']':
			depth--
		case ':':
			if depth == 1 && curValid {
				keys = append(keys, cur.String())
				curValid = false
				expectKey = false
			}
		case ',':
			if depth == 1 {
				expectKey = true
			}
		}
	}
	return keys, len(keys) >= 2
}

// keysAscending reports whether keys are in non-descending byte order — the shape
// Go's json.Marshal produces from a map. Equal adjacent keys can't occur in valid
// JSON objects, so non-descending and strictly-ascending coincide here.
func keysAscending(keys []string) bool {
	for i := 1; i < len(keys); i++ {
		if keys[i-1] > keys[i] {
			return false
		}
	}
	return true
}

// RelayRewrites reports whether any protocol-fidelity fingerprint fired — i.e. the
// stream shows a sign of the relay re-serializing rather than forwarding Anthropic's
// bytes. Used by the report layer to decide whether to emit the session-level
// fidelity note. Never a verdict: it says nothing about whether this stream
// disconnected, only that the relay's stop_reason and usage are its own assertions.
func (s *SSEState) RelayRewrites() bool {
	return s.KeysAlphabetical() || s.IDShape == "uuid" || s.MissingStopSeq || s.UsageMismatch()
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
