package report

// Offline analyzer: reads a JSONL log written by the proxy and prints a report
// of how streams to the relay ended — verdict breakdown, HTTP error grouping,
// suspected disconnects, probe-failure correlation, and handshake latency.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"ccwatcher/internal/diag"
	"ccwatcher/internal/logx"
)

type logEvent struct {
	Event       string      `json:"event"`
	TS          string      `json:"ts"`
	ID          int         `json:"id"`
	Host        string      `json:"host"`
	Verdict     string      `json:"verdict"`
	DurationMS  int64       `json:"durationMs"`
	StreamWinMS int64       `json:"streamWindowMs"`
	BytesDown   int64       `json:"bytesDown"`
	ClosedBy    string      `json:"closedBy"`
	Error       string      `json:"error"`
	Stalls      []any       `json:"stalls"`
	SSE         *sseLogView `json:"sse"`
	CountTokens int         `json:"countTokens"`
	Err         string      `json:"err"`
	TotalMS     float64     `json:"totalMs"`
}

type sseLogView struct {
	Events      int    `json:"events"`
	LastType    string `json:"lastType"`
	GotStop     bool   `json:"gotStop"`
	StopReason  string `json:"stopReason"`
	GotText     bool   `json:"gotText"`
	GotThinking bool   `json:"gotThinking"`
	HasAnswer   bool   `json:"hasAnswer"`
	TextChars   int    `json:"textChars"`
	TextDeltas  int    `json:"textDeltas"`
	ThinkChars  int    `json:"thinkChars"`
	TextTail    string `json:"textTail"`
	// UsageSource names the event the prompt-side counts came from
	// ("message_start" or "message_delta"), so a reader never compares numbers
	// that came from different events. UsageStart and UsageFinal hold each source
	// separately; either may be nil when that event carried no usage.
	UsageSource string        `json:"usageSource"`
	UsageStart  *usageLogView `json:"usageStart"`
	UsageFinal  *usageLogView `json:"usageFinal"`
	// Protocol-fidelity fingerprints: session-level tells that the relay unpacks
	// and re-serializes the Anthropic protocol rather than forwarding it. Never a
	// verdict — they fire on healthy and broken streams alike; they only feed the
	// session-level note that the relay's stop_reason and usage are its own.
	IDShape          string `json:"idShape"`
	MissingStopSeq   bool   `json:"missingStopSeq"`
	KeysAlphabetical bool   `json:"keysAlphabetical"`
	SawPing          bool   `json:"sawPing"`
	// EchoSuspected marks a turn where the model transcribed a forged tool result
	// into its own answer text (the "user Tool results:" phenomenon). Never a
	// verdict — the stream closed clean; it feeds a session-level annotation only.
	EchoSuspected bool `json:"echoSuspected"`
	// ShortAnswer marks a clean end_turn whose answer was real but very short, with
	// no tool call. A weak signal, never a verdict: it earns attention only when a
	// run already shows a hard forged-completion signal.
	ShortAnswer bool `json:"shortAnswer"`
}

type usageLogView struct {
	InputTokens       int `json:"inputTokens"`
	OutputTokens      int `json:"outputTokens"`
	CacheReadTokens   int `json:"cacheReadTokens"`
	CacheCreateTokens int `json:"cacheCreateTokens"`
}

// prompt returns the prompt-side counts from whichever source UsageSource names,
// so the aggregation never mixes message_start and message_delta figures. Returns
// zeros when neither source is present.
func (v *sseLogView) prompt() (in, cacheRead, cacheCreate int) {
	u := v.UsageStart
	if v.UsageSource == "message_delta" {
		u = v.UsageFinal
	}
	if u == nil {
		return 0, 0, 0
	}
	return u.InputTokens, u.CacheReadTokens, u.CacheCreateTokens
}

// output returns the highest output count either source acknowledged.
func (v *sseLogView) output() int {
	out := 0
	if v.UsageStart != nil {
		out = v.UsageStart.OutputTokens
	}
	if v.UsageFinal != nil && v.UsageFinal.OutputTokens > out {
		out = v.UsageFinal.OutputTokens
	}
	return out
}

// bufferedStream reports whether a streaming response arrived as one buffered
// burst rather than progressively: a non-trivial body delivered inside a stream
// window under 200ms. This mirrors diag.ConnStat.BufferedStream, applied to the
// logged fields. It is a timing tell, never a verdict — the response is complete
// and correct, only its "streaming" was faked by a relay that collected the whole
// upstream reply and replayed it at once. A stream must have actually happened
// (an SSE event or two) for the window to mean anything.
func (e *logEvent) bufferedStream() bool {
	if e.SSE == nil || e.SSE.Events == 0 || e.BytesDown <= bufferedByteFloor {
		return false
	}
	return e.StreamWinMS > 0 && e.StreamWinMS < bufferedWindowMS
}

// bufferedByteFloor / bufferedWindowMS bound bufferedStream, matching the diag
// package's thresholds: over 512 bytes yet streaming for under 200ms looks like a
// buffered replay rather than a progressive stream.
const (
	bufferedByteFloor = 512
	bufferedWindowMS  = 200
)

// shortAnswerTokens mirrors diag's shortOutputTokens so the report can name the
// threshold it is describing. The classification itself is done in diag (logged
// as sse.shortAnswer); this is only for the printed line.
const shortAnswerTokens = 40

type kv struct {
	k string
	n int
}

// Run resolves the log file (explicit path, else today's under logDir) and
// prints the report. args is the raw CLI tail so an explicit path after
// --analyze can be honored.
func Run(logDir string, args []string) {
	explicit := ""
	for i, a := range args {
		if a == "--analyze" && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			explicit = args[i+1]
		}
	}

	// An explicit path is read on its own. Otherwise read today's whole rotated
	// series (archives in write order, then the active file) so a day split across
	// several files still reports as one run.
	var files []string
	label := ""
	if explicit != "" {
		files = []string{explicit}
		label = explicit
	} else {
		day := time.Now().UTC().Format("2006-01-02")
		files = logx.SeriesFor(logDir, day)
		switch len(files) {
		case 0:
			fmt.Fprintf(os.Stderr, "no log file for %s in %s\n", day, logDir)
			os.Exit(1)
		case 1:
			label = files[0]
		default:
			label = fmt.Sprintf("%s (+%d rotated archive(s))", files[len(files)-1], len(files)-1)
		}
	}

	var closes, stalls, probes, probeFails []logEvent
	for _, file := range files {
		f, err := os.Open(file)
		if err != nil {
			fmt.Fprintf(os.Stderr, "no log file: %s\n", file)
			os.Exit(1)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1024*1024), 8*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var e logEvent
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				continue
			}
			switch e.Event {
			case "conn_close":
				closes = append(closes, e)
			case "stall":
				stalls = append(stalls, e)
			case "probe":
				probes = append(probes, e)
				if e.Err != "" {
					probeFails = append(probeFails, e)
				}
			}
		}
		f.Close()
	}

	// Determine the dominant host among closed connections (no hardcoded domain).
	hostCounts := map[string]int{}
	for _, c := range closes {
		hostCounts[c.Host]++
	}
	primary := ""
	best := 0
	for h, n := range hostCounts {
		if n > best {
			best, primary = n, h
		}
	}

	var primaryCloses []logEvent
	for _, c := range closes {
		if c.Host == primary {
			primaryCloses = append(primaryCloses, c)
		}
	}

	fmt.Printf("\n=== ccwatcher report ===\n")
	fmt.Printf("log: %s\n", label)
	fmt.Printf("primary host: %s\n", primary)
	fmt.Printf("connections closed: %d (to primary host: %d)\n", len(closes), len(primaryCloses))
	fmt.Printf("live stalls observed: %d\n", len(stalls))
	fmt.Printf("health probes: %d, failed: %d\n", len(probes), len(probeFails))

	// Verdict breakdown.
	byVerdict := map[string]int{}
	for _, c := range primaryCloses {
		byVerdict[c.Verdict]++
	}
	fmt.Printf("\n--- how connections to %s ended ---\n", primary)
	var vs []kv
	for k, n := range byVerdict {
		vs = append(vs, kv{k, n})
	}
	sort.Slice(vs, func(i, j int) bool { return vs[i].n > vs[j].n })
	for _, v := range vs {
		fmt.Printf("  %4d  %s\n", v.n, v.k)
	}

	// Token usage across the day's streams to the primary host. Only streams that
	// carried a usage payload count toward the "with usage" tally; the rest (errors,
	// truncated-before-first-usage) simply contribute nothing. Prompt-side counts
	// are read through prompt(), which always uses a single source (usageSource) so
	// the sum never mixes message_start and message_delta figures — the mismatch
	// that produced the bogus "context over 100k always fails" correlation.
	var inTok, outTok, cacheRead, cacheCreate, withUsage, mismatched int
	for _, c := range primaryCloses {
		if c.SSE == nil {
			continue
		}
		in, cr, cc := c.SSE.prompt()
		out := c.SSE.output()
		if in == 0 && out == 0 && cr == 0 && cc == 0 {
			continue
		}
		withUsage++
		inTok += in
		outTok += out
		cacheRead += cr
		cacheCreate += cc
		// Both sources present and disagreeing means the relay is rewriting usage,
		// so its numbers (and stop_reason) are assertions, not observations.
		if c.SSE.UsageStart != nil && c.SSE.UsageFinal != nil &&
			(c.SSE.UsageStart.InputTokens != c.SSE.UsageFinal.InputTokens ||
				c.SSE.UsageStart.CacheReadTokens != c.SSE.UsageFinal.CacheReadTokens ||
				c.SSE.UsageStart.CacheCreateTokens != c.SSE.UsageFinal.CacheCreateTokens) {
			mismatched++
		}
	}
	if withUsage > 0 {
		fmt.Printf("\n--- token usage (%d stream(s) with usage) ---\n", withUsage)
		fmt.Printf("  input        : %d\n", inTok)
		fmt.Printf("  output       : %d\n", outTok)
		fmt.Printf("  cache read   : %d\n", cacheRead)
		fmt.Printf("  cache create : %d\n", cacheCreate)
		fmt.Printf("  total        : %d  (input+output+cache, prompt side from usageSource)\n", inTok+outTok+cacheRead+cacheCreate)
		if mismatched > 0 {
			fmt.Printf("  ⚠ %d/%d stream(s) reported different usage in message_start vs message_delta\n", mismatched, withUsage)
			fmt.Printf("    → the relay is rewriting usage; treat its token counts and stop_reason as assertions, not upstream signals\n")
		}
	}

	// Protocol fidelity. These fingerprints tell whether the relay forwards
	// Anthropic's bytes or unpacks and re-serializes every event. They fire on
	// healthy and broken streams alike, so they are deliberately NOT verdicts and
	// never enter the suspected-disconnect list — a signal that triggers on every
	// stream classifies nothing. Their worth is this one session-level conclusion:
	// if the relay is rewriting the protocol, then its stop_reason and usage are
	// the relay's own assertions, not observations of what the upstream sent — which
	// reframes every "clean_stop:end_turn" as unverifiable. Reported as ratios
	// (n/total) so a mix (some forwarded, some rewritten) stays visible rather than
	// collapsing to a yes/no.
	var fidStreams, keysAlpha, uuidIDs, missingStopSeq, sawPing int
	for _, c := range primaryCloses {
		if c.SSE == nil || c.SSE.Events == 0 {
			continue
		}
		fidStreams++
		if c.SSE.KeysAlphabetical {
			keysAlpha++
		}
		if c.SSE.IDShape == "uuid" {
			uuidIDs++
		}
		if c.SSE.MissingStopSeq {
			missingStopSeq++
		}
		if c.SSE.SawPing {
			sawPing++
		}
	}
	if fidStreams > 0 && (keysAlpha > 0 || uuidIDs > 0 || missingStopSeq > 0 || mismatched > 0) {
		fmt.Printf("\n--- relay protocol fidelity (%d stream(s)) ---\n", fidStreams)
		if keysAlpha > 0 {
			fmt.Printf("  %d/%d  SSE JSON keys in alphabetical order (re-serialized via a map, not forwarded)\n", keysAlpha, fidStreams)
		}
		if uuidIDs > 0 {
			fmt.Printf("  %d/%d  message id is a UUID, not Anthropic's msg_ form (relay re-signed it)\n", uuidIDs, fidStreams)
		}
		if missingStopSeq > 0 {
			fmt.Printf("  %d/%d  message_delta missing stop_sequence (a real Anthropic delta always carries it)\n", missingStopSeq, fidStreams)
		}
		if mismatched > 0 {
			fmt.Printf("  %d/%d  usage differs between message_start and message_delta (relay rewrote the counts)\n", mismatched, withUsage)
		}
		// A relay that forwards bytes keeps Anthropic's periodic pings; near-total
		// absence corroborates buffering + re-emission, so note it as supporting,
		// not decisive.
		if sawPing == 0 {
			fmt.Printf("  0/%d  streams carried an event: ping (a byte-forwarding relay would relay Anthropic's)\n", fidStreams)
		}
		fmt.Printf("  → this relay rewrites the Anthropic protocol; its stop_reason and usage are its own\n")
		fmt.Printf("    assertions, not raw upstream signals — a \"clean_stop:end_turn\" here is unverifiable\n")
	}

	// Forged tool-result echoes: turns where the model transcribed a fabricated
	// tool result into its own answer text (the "user Tool results:" phenomenon).
	// These are NOT disconnects — the stream closed clean and end_turn is correct —
	// so they never enter the suspected list; they are surfaced here on their own
	// because a run peppered with them means the relay is flattening the structured
	// conversation into a plain-text transcript and letting the model write past its
	// own turn. Listed as the last few examples so the pattern is inspectable.
	var echoes []logEvent
	for _, c := range primaryCloses {
		if c.SSE != nil && c.SSE.EchoSuspected {
			echoes = append(echoes, c)
		}
	}
	if len(echoes) > 0 {
		fmt.Printf("\n--- forged tool-result echoes (%d stream(s)) ---\n", len(echoes))
		fmt.Printf("  the model transcribed a fabricated tool result into its own answer — the relay is\n")
		fmt.Printf("  flattening the conversation to text and the model wrote past its own turn. These\n")
		fmt.Printf("  are NOT disconnects: each closed clean on end_turn. The visible symptom is a tool\n")
		fmt.Printf("  call that silently went nowhere.\n")
		start := 0
		if len(echoes) > 10 {
			start = len(echoes) - 10
		}
		for _, c := range echoes[start:] {
			fmt.Printf("  #%d %s  %s  out=%d chars in %d delta(s)\n",
				c.ID, c.TS, c.Verdict, c.SSE.TextChars, c.SSE.TextDeltas)
		}
	}

	// Buffered fake-streams: a sizable response delivered in a stream window under
	// 200ms means the relay collected the whole upstream response and flushed it in
	// one burst rather than forwarding tokens as they arrived. This is NOT a
	// disconnect — the body is complete and correct — so it never enters the
	// suspected list; it is surfaced here because a stream that never actually
	// streamed defeats incremental rendering and hides upstream stalls behind the
	// relay's buffer.
	var buffered []logEvent
	for _, c := range primaryCloses {
		if c.bufferedStream() {
			buffered = append(buffered, c)
		}
	}
	if len(buffered) > 0 {
		fmt.Printf("\n--- buffered fake-streams (%d stream(s)) ---\n", len(buffered))
		fmt.Printf("  a sizable body arrived in a sub-200ms window — the relay buffered the whole\n")
		fmt.Printf("  upstream response and flushed it at once, so \"streaming\" never actually\n")
		fmt.Printf("  streamed. NOT a disconnect: the body is complete. It defeats incremental\n")
		fmt.Printf("  rendering and hides upstream stalls behind the relay's buffer.\n")
		start := 0
		if len(buffered) > 10 {
			start = len(buffered) - 10
		}
		for _, c := range buffered[start:] {
			fmt.Printf("  #%d %s  %s  window=%dms down=%.1fKB\n",
				c.ID, c.TS, c.Verdict, c.StreamWinMS, float64(c.BytesDown)/1024)
		}
	}

	// Weak signals: short clean end_turns. A terse answer is normal on its own, so
	// this is NEVER a verdict and NEVER enters the suspected list. It is reported
	// only as corroboration: when the run already carries a hard forged-completion
	// signal (stop_no_answer / forged_stop:* / tool_use_no_tool), a cluster of very
	// short end_turns suggests the relay is degrading completions — substituting
	// terse or empty replies for real work — rather than dropping streams outright.
	// With no hard signal present, the count is shown as a plain FYI, explicitly
	// labeled as not-a-disconnect, so it can't be misread as a problem on its own.
	var shortAnswers int
	for _, c := range primaryCloses {
		if c.SSE != nil && c.SSE.ShortAnswer {
			shortAnswers++
		}
	}
	hardForged := 0
	for _, c := range primaryCloses {
		if c.Verdict == "stop_no_answer" || c.Verdict == "tool_use_no_tool" ||
			strings.HasPrefix(c.Verdict, "forged_stop:") {
			hardForged++
		}
	}
	if shortAnswers > 0 {
		fmt.Printf("\n--- weak signals: short answers (%d clean end_turn(s)) ---\n", shortAnswers)
		if hardForged > 0 {
			fmt.Printf("  %d clean end_turn(s) delivered under %d output tokens, alongside %d hard\n", shortAnswers, shortAnswerTokens, hardForged)
			fmt.Printf("  forged-completion verdict(s) this run → the relay may be degrading completions\n")
			fmt.Printf("  (substituting terse replies for real work), not only dropping streams. Read the\n")
			fmt.Printf("  suspected list above together with these.\n")
		} else {
			fmt.Printf("  %d clean end_turn(s) delivered under %d output tokens. On their own these are\n", shortAnswers, shortAnswerTokens)
			fmt.Printf("  NOT disconnects — a terse answer is normal. Noted only so a later run with a\n")
			fmt.Printf("  forged-completion signal has this baseline to compare against.\n")
		}
	}

	// count_tokens requests: what Claude Code asked the relay for when deciding
	// whether to auto-compact. A count that looks wrong here (e.g. far below the
	// real context size) is a lead for "compaction never fires". We list the
	// individual counts so an off pattern stands out.
	var ctVals []int
	for _, c := range primaryCloses {
		if c.CountTokens > 0 {
			ctVals = append(ctVals, c.CountTokens)
		}
	}
	if len(ctVals) > 0 {
		sum := 0
		mx := 0
		for _, v := range ctVals {
			sum += v
			if v > mx {
				mx = v
			}
		}
		fmt.Printf("\n--- count_tokens requests (%d) ---\n", len(ctVals))
		fmt.Printf("  max reported : %d\n", mx)
		fmt.Printf("  avg reported : %d\n", sum/len(ctVals))
		fmt.Printf("  (this is the context size Claude Code sees when deciding whether to auto-compact)\n")
	}

	// HTTP error status breakdown: the verdict already carries the exact code
	// (http_error:<code>), but grouping them makes the pattern obvious — a run of
	// 502/504 points at the relay/gateway, 429 at rate limiting, 401/403 at auth.
	byStatus := map[string]int{}
	httpErrs := 0
	for _, c := range primaryCloses {
		if code := strings.TrimPrefix(c.Verdict, "http_error:"); code != c.Verdict {
			byStatus[code]++
			httpErrs++
		}
	}
	if httpErrs > 0 {
		fmt.Printf("\n--- HTTP error responses (%d) ---\n", httpErrs)
		var ss []kv
		for k, n := range byStatus {
			ss = append(ss, kv{k, n})
		}
		sort.Slice(ss, func(i, j int) bool { return ss[i].n > ss[j].n })
		for _, s := range ss {
			_, _, cause := diag.VerdictZH("http_error:" + s.k)
			fmt.Printf("  %4d  %s  %s\n", s.n, s.k, cause)
		}
	}

	// Suspected disconnects. Verdicts that mean "this completed fine" are listed
	// explicitly and short-circuit: a non-streaming answer closes from the server
	// side and can be under 200 bytes, so the heuristics below would otherwise
	// flag every healthy count_tokens and non-streamed reply.
	var suspicious []logEvent
	for _, c := range primaryCloses {
		switch {
		case strings.HasPrefix(c.Verdict, "clean_stop:"),
			c.Verdict == "non_stream_ok",
			c.Verdict == "count_tokens_ok",
			c.Verdict == "client_closed_first":
			continue
		}
		bad := len(c.Stalls) > 0 ||
			strings.Contains(c.Verdict, "reset") ||
			strings.Contains(c.Verdict, "timeout") ||
			strings.Contains(c.Verdict, "error") ||
			strings.Contains(c.Verdict, "truncated") ||
			strings.Contains(c.Verdict, "stalled") ||
			strings.Contains(c.Verdict, "incomplete") ||
			strings.HasPrefix(c.Verdict, "forged_stop:") ||
			c.Verdict == "stop_no_answer" ||
			c.Verdict == "tool_use_no_tool" ||
			c.Verdict == "tool_args_empty" ||
			c.Verdict == "stop_no_reason" ||
			(c.SSE != nil && c.SSE.Events > 0 && !c.SSE.GotStop) ||
			(c.ClosedBy == "server" && c.BytesDown < 200)
		if bad {
			suspicious = append(suspicious, c)
		}
	}
	if len(suspicious) > 0 {
		fmt.Printf("\n--- suspected disconnect events (%d) ---\n", len(suspicious))
		start := 0
		if len(suspicious) > 20 {
			start = len(suspicious) - 20
		}
		for _, c := range suspicious[start:] {
			sse := ""
			if c.SSE != nil {
				sse = fmt.Sprintf(" sse=%d(last=%s,stop=%v,reason=%s)",
					c.SSE.Events, c.SSE.LastType, c.SSE.GotStop, c.SSE.StopReason)
			}
			errStr := ""
			if c.Error != "" {
				errStr = " err=" + c.Error
			}
			fmt.Printf("  #%d %s  %s  dur=%.1fs down=%.1fKB stalls=%d closedBy=%s%s%s\n",
				c.ID, c.TS, c.Verdict, float64(c.DurationMS)/1000,
				float64(c.BytesDown)/1024, len(c.Stalls), c.ClosedBy, sse, errStr)
		}
	}

	// Correlate probe failures near disconnects (±20s).
	if len(suspicious) > 0 && len(probeFails) > 0 {
		fmt.Printf("\n--- probe failures near disconnects (±20s) ---\n")
		for _, c := range suspicious {
			ct, err := time.Parse(time.RFC3339Nano, c.TS)
			if err != nil {
				continue
			}
			var near []string
			for _, pf := range probeFails {
				pt, err := time.Parse(time.RFC3339Nano, pf.TS)
				if err != nil {
					continue
				}
				if math.Abs(pt.Sub(ct).Seconds()) <= 20 {
					near = append(near, pf.Err)
				}
			}
			if len(near) > 0 {
				fmt.Printf("  disconnect #%d @ %s coincides with %d probe failure(s): %s\n",
					c.ID, c.TS, len(near), strings.Join(near, ", "))
			}
		}
	}

	// Probe latency stats.
	var totals []float64
	for _, p := range probes {
		if p.Err == "" && p.TotalMS > 0 {
			totals = append(totals, p.TotalMS)
		}
	}
	if len(totals) > 0 {
		sort.Float64s(totals)
		pct := func(q float64) float64 {
			idx := int(q * float64(len(totals)))
			if idx >= len(totals) {
				idx = len(totals) - 1
			}
			return totals[idx]
		}
		fmt.Printf("\n--- handshake latency to endpoint (ms) ---\n")
		fmt.Printf("  p50=%.0f  p90=%.0f  p99=%.0f  max=%.0f\n",
			pct(0.5), pct(0.9), pct(0.99), totals[len(totals)-1])
	}

	fmt.Printf("\n--- reading the verdicts ---\n")
	fmt.Println("  truncated_no_stop                 : relay ENDED the SSE stream with no message_stop — silent 断流, the relay's fault.")
	fmt.Println("  stop_no_answer                    : relay sent a clean end_turn but delivered only thinking, no answer text or tool call — a likely FORGED completion. Suspect 断流 disguised as success.")
	fmt.Println("  forged_stop:dangling_text         : end_turn, but the answer text stops on a dangling marker (a colon, a comma) with no tool call — a sentence cut mid-thought that end_turn declared complete. Likely an upstream truncation the relay reforged into a clean stop.")
	fmt.Println("  tool_args_incomplete              : a tool call's non-empty arguments failed to parse as JSON — relay split/truncated the tool stream.")
	fmt.Println("  tool_use_no_tool                  : stop_reason=tool_use but the stream carried no tool block at all — self-contradictory, so the completion was very likely forged.")
	fmt.Println("  tool_args_empty                   : a named tool arrived with empty arguments — its argument stream was probably dropped (a few no-arg tools legitimately take {}).")
	fmt.Println("  stop_no_reason                    : message_stop arrived but no stop_reason ever did — the stream was assembled wrong, terminator without the metadata.")
	fmt.Println("  clean_stop:end_turn               : normal, complete response (relay sent a proper stop_reason).")
	fmt.Println("  clean_stop:max_tokens             : hit the output token cap — not a disconnect, raise max_tokens.")
	fmt.Println("  non_stream_ok                     : a \"stream\":false request returned its whole JSON body — normal (it never sends message_stop).")
	fmt.Println("  non_stream_incomplete             : a non-streaming response was cut off before the body finished.")
	fmt.Println("  sse_error:<type>                  : relay sent an explicit SSE error event (see bodySample).")
	fmt.Println("  server_reset / stalled_then_reset : upstream dropped the stream — server or network side.")
	fmt.Println("  stalled_then_close                : stream went idle then ended — classic 断流.")
	fmt.Println("  timeout                           : connection idle-timed out — network path or middlebox.")
	fmt.Println("  client_closed_first               : Claude Code / you closed it (normal, or a client-side abort).")
	fmt.Println("  http_error:<code>                 : relay/upstream returned an HTTP error status (429=rate-limit, 5xx=gateway/upstream; see bodySample).")
	fmt.Println("\nIf probe failures coincide with disconnects, the cause is your network path.")
	fmt.Println("If probes stay healthy but streams get truncated/reset, the cause is upstream (relay or its origin).")
}
