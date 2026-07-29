package proxy

// The proxy core: a CONNECT proxy that decrypts the relay host with our leaf
// cert, tunnels every other host untouched, relays each decrypted request to the
// real relay, and records how the response stream ends. finish() emits both the
// machine-readable JSONL event and the human-readable .log line.

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"ccwatcher/internal/config"
	"ccwatcher/internal/diag"
	"ccwatcher/internal/logx"
)

// Proxy is the decrypting CONNECT proxy. Fields are exported so main (and tests)
// can construct one directly.
type Proxy struct {
	Cfg    config.Config
	Log    *logx.Logger
	TLSCfg *tls.Config

	connN int
	mu    sync.Mutex
}

func (p *Proxy) nextID() int {
	p.mu.Lock()
	p.connN++
	n := p.connN
	p.mu.Unlock()
	return n
}

// ServeHTTP handles CONNECT: decrypt the relay host, tunnel everything else.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.Error(w, "use CONNECT", http.StatusMethodNotAllowed)
		return
	}
	host, _, _ := net.SplitHostPort(r.Host)
	if host == "" {
		host = r.Host
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	if host == p.Cfg.Target {
		p.handleDecrypt(clientConn)
	} else {
		p.handleTunnel(clientConn, r.Host)
	}
}

// handleTunnel passes non-relay hosts through untouched (no decryption).
func (p *Proxy) handleTunnel(client net.Conn, hostport string) {
	defer client.Close()
	if _, _, err := net.SplitHostPort(hostport); err != nil {
		hostport = net.JoinHostPort(hostport, "443")
	}
	up, err := net.DialTimeout("tcp", hostport, 10*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	go io.Copy(up, client)
	io.Copy(client, up)
}

// handleDecrypt terminates TLS with our leaf cert, then serves the decrypted
// HTTP request(s) on the connection.
func (p *Proxy) handleDecrypt(client net.Conn) {
	tlsConn := tls.Server(client, p.TLSCfg)
	if err := tlsConn.Handshake(); err != nil {
		p.Log.Event(map[string]any{"event": "tls_handshake_error", "code": err.Error()})
		client.Close()
		return
	}
	// Serve HTTP/1.1 over the decrypted conn. One goroutine reads requests.
	br := bufio.NewReader(tlsConn)
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			tlsConn.Close()
			return
		}
		if !p.handleRequest(tlsConn, req) {
			tlsConn.Close()
			return
		}
	}
}

// handleRequest proxies one decrypted request to the real relay and records the
// stream. Returns false when the connection should close.
func (p *Proxy) handleRequest(client net.Conn, req *http.Request) bool {
	id := p.nextID()
	start := time.Now()
	// Classify the endpoint precisely. count_tokens shares the /v1/messages
	// prefix but is a plain JSON request/response, not an SSE stream — treating it
	// as a stream would flag every count as a truncated_no_stop 断流. Check it
	// first; whether the remaining /v1/messages traffic is actually a stream is
	// decided from the response Content-Type below, not from the path alone.
	path := req.URL.Path
	isCount := strings.HasSuffix(path, "/v1/messages/count_tokens") ||
		strings.HasSuffix(path, "/messages/count_tokens")
	isMessages := !isCount && strings.Contains(path, "/v1/messages")
	stat := &diag.ConnStat{
		ID:            id,
		Host:          p.Cfg.Target,
		Method:        req.Method,
		Path:          path,
		IsCountTokens: isCount,
	}

	// Read the request body so we can both forward it and record it. This is the
	// decrypted plaintext of what the client sent upstream (for /v1/messages, that
	// includes the system prompt, messages, and tool definitions). We buffer it
	// fully, then hand the relay a fresh reader over the same bytes. Requests here
	// are bounded by the relay/upstream body limits, so buffering is safe.
	var reqBody []byte
	if req.Body != nil {
		reqBody, _ = io.ReadAll(req.Body)
		req.Body.Close()
	}
	stat.BytesUp = int64(len(reqBody))

	// Capture the request body when full-body logging is on. Cap it so a large
	// context or tool-result payload can't blow up the log line, but keep BOTH
	// ends: the head holds the system prompt and tool definitions, the tail holds
	// the current user turn — the two things worth seeing, and single-ended
	// sampling would drop one of them.
	if p.Cfg.BodyMode == "full" && len(reqBody) > 0 {
		stat.ReqSample = sampleHeadTail(string(reqBody), 5000, 3000)
	}

	// Build the upstream request to the real relay over normal TLS.
	upURL := fmt.Sprintf("https://%s:%d%s", p.Cfg.Target, p.Cfg.TargetPrt, req.URL.RequestURI())
	upReq, err := http.NewRequest(req.Method, upURL, bytes.NewReader(reqBody))
	if err != nil {
		return false
	}
	for k, vv := range req.Header {
		// Drop compression so the SSE stream stays plaintext for parsing.
		if strings.EqualFold(k, "Accept-Encoding") {
			continue
		}
		for _, v := range vv {
			upReq.Header.Add(k, v)
		}
	}
	upReq.Host = p.Cfg.Target

	client.SetDeadline(time.Time{}) // stream can be long; manage idleness ourselves

	resp, err := StreamClient.Do(upReq)
	if err != nil {
		stat.ErrStr = err.Error()
		stat.ClosedBy = "server"
		stat.Reason = "upstream_error"
		p.finish(stat, start)
		writeGatewayError(client)
		return false
	}
	defer resp.Body.Close()
	stat.Status = resp.StatusCode

	// Now that the response headers are in, decide whether this really is an SSE
	// stream. The path alone is not enough: a /v1/messages call with "stream":false
	// returns one plain JSON message and never sends message_stop, so treating it
	// as a stream would report every successful non-streaming call as a truncated
	// 断流. text/event-stream is the authoritative signal.
	if isMessages {
		if isEventStream(resp.Header.Get("Content-Type")) {
			stat.IsStream = true
			stat.SSE = &diag.SSEState{}
		} else {
			stat.IsNonStream = true
		}
	}

	// Write status line + headers back to the client. Strip hop-by-hop headers
	// and force close-delimited framing: we relay an unknown-length body (SSE)
	// over a hijacked socket. Node's http server used to add chunked encoding for
	// us; here we must frame it ourselves, and read-until-close is the only
	// framing that stays unambiguous without re-chunking every stream.
	var hdr strings.Builder
	fmt.Fprintf(&hdr, "HTTP/1.1 %d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode))
	for k, vv := range resp.Header {
		if isHopByHop(k) {
			continue
		}
		for _, v := range vv {
			fmt.Fprintf(&hdr, "%s: %s\r\n", k, v)
		}
	}
	hdr.WriteString("Connection: close\r\n")
	hdr.WriteString("\r\n")
	if _, err := client.Write([]byte(hdr.String())); err != nil {
		stat.ClosedBy = "client"
		p.finish(stat, start)
		return false
	}

	// Relay the body, watching for idle stalls and parsing SSE as we go.
	stall := newStallWatcher(p, stat, start)
	defer stall.stop()

	var bodyBuf strings.Builder
	buf := make([]byte, 32*1024)
	firstByte := false
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if !firstByte {
				firstByte = true
				stat.TTFBMS = time.Since(start).Milliseconds()
			}
			stall.mark()
			stat.BytesDown += int64(n)
			chunk := buf[:n]
			if stat.IsStream && stat.SSE != nil {
				stat.SSE.Feed(string(chunk))
			}
			// Capture the body when full-body logging is on, whenever the relay
			// returned an HTTP error — the error JSON (e.g. {"type":"error",...}) is
			// the most useful thing to see, and it's small — or for a count_tokens
			// response, whose tiny {"input_tokens":N} body we parse below regardless
			// of body mode. Cap the capture so a huge page can't blow up memory.
			if p.Cfg.BodyMode == "full" || stat.IsCountTokens || (stat.Status >= 400 && bodyBuf.Len() < 8*1024) {
				bodyBuf.Write(chunk)
			}
			if _, werr := client.Write(chunk); werr != nil {
				stat.ClosedBy = "client"
				stat.Reason = "client_write_error"
				p.finish(stat, start)
				return false
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				stat.UpstrEnded = true
				stat.ClosedBy = "server"
				stat.Reason = "upstream_end"
			} else {
				stat.ErrStr = rerr.Error()
				stat.ClosedBy = "server"
				stat.Reason = "upstream_error"
			}
			break
		}
	}

	// For a count_tokens response, extract the input_tokens the relay returned.
	// Its body is the small {"input_tokens":N} JSON we always buffered above.
	if stat.IsCountTokens && stat.Status < 400 {
		stat.CountTokens = diag.ParseCountTokens(bodyBuf.String())
	}

	if p.Cfg.BodyMode == "full" {
		// Keep both ends: the head holds message_start (initial usage, model) or an
		// error's type, the tail holds how the stream actually ended — the decisive
		// signal for a 断流. A single-ended cut would drop whichever one mattered.
		stat.BodySample = sampleHeadTail(bodyBuf.String(), 2000, 2000)
	} else if stat.Status >= 400 && bodyBuf.Len() > 0 {
		// For an error response the message lives at the head, so a leading slice is
		// enough; keep it regardless of body mode.
		stat.BodySample = headBytes(bodyBuf.String(), 2000)
	}
	p.finish(stat, start)

	// We advertised Connection: close and used close-delimited framing, so this
	// connection is single-use. Always close it.
	return false
}

// finish emits the machine-readable JSONL event and the human-readable .log line
// for one completed connection.
func (p *Proxy) finish(stat *diag.ConnStat, start time.Time) {
	stat.DurationMS = time.Since(start).Milliseconds()
	stat.Verdict = stat.Classify()

	m := map[string]any{
		"event":      "conn_close",
		"id":         stat.ID,
		"host":       stat.Host,
		"method":     stat.Method,
		"path":       stat.Path,
		"status":     stat.Status,
		"ttfbMs":     stat.TTFBMS,
		"durationMs": stat.DurationMS,
		// streamWindowMs is durationMs - ttfbMs: how long the body spent actually
		// streaming after the first byte. Near-zero for a sizable body means the relay
		// buffered the whole upstream response and flushed it in one burst — a fake
		// stream. The report flags that; it is a timing tell, never a verdict.
		"streamWindowMs": stat.StreamWindowMS(),
		"bytesUp":        stat.BytesUp,
		"bytesDown":      stat.BytesDown,
		"stalls":         stat.Stalls,
		"closedBy":       stat.ClosedBy,
		"reason":         stat.Reason,
		"verdict":        stat.Verdict,
	}
	if stat.ErrStr != "" {
		m["error"] = stat.ErrStr
	}
	if stat.SSE != nil {
		sseMap := map[string]any{
			"events":      stat.SSE.Events,
			"lastType":    stat.SSE.LastType,
			"gotStop":     stat.SSE.GotStop,
			"stopReason":  stat.SSE.StopReason,
			"gotText":     stat.SSE.GotText,
			"gotThinking": stat.SSE.GotThinking,
			"hasAnswer":   stat.SSE.HasAnswer(),
		}
		if tools := stat.SSE.ToolList(); len(tools) > 0 {
			sseMap["tools"] = tools
		}
		// Stream text statistics: how much answer text the turn produced, in how
		// many deltas, how much hidden reasoning, and the trailing stretch of text.
		// These show the shape of the response — a forged end_turn over a truncated
		// stream leaves a short answer ending on a dangling marker, which textTail
		// captures. Only emitted when the stream carried text, to keep the record
		// quiet for tool-only or empty turns.
		if stat.SSE.TextChars > 0 || stat.SSE.TextDeltas > 0 {
			sseMap["textChars"] = stat.SSE.TextChars
			sseMap["textDeltas"] = stat.SSE.TextDeltas
			if tail := stat.SSE.TextTail(); tail != "" {
				sseMap["textTail"] = tail
			}
			if stat.SSE.DanglingText() {
				sseMap["danglingText"] = true
			}
		}
		if stat.SSE.ThinkChars > 0 {
			sseMap["thinkChars"] = stat.SSE.ThinkChars
		}
		// Usage is kept per source event, never merged: a relay that rewrites the
		// protocol reports different numbers in message_start vs message_delta, and
		// collapsing them makes the same field mean different things depending on how
		// far the stream got. Emit both, plus usageSource naming which one the
		// prompt-side summary drew from, and usageMismatch flagging disagreement.
		if stat.SSE.GotUsage() {
			sseMap["usageSource"] = stat.SSE.UsageSource()
			if stat.SSE.UsageMismatch() {
				sseMap["usageMismatch"] = true
			}
			if stat.SSE.GotStartUsage {
				sseMap["usageStart"] = map[string]any{
					"inputTokens":       stat.SSE.StartInputTokens,
					"outputTokens":      stat.SSE.StartOutputTokens,
					"cacheReadTokens":   stat.SSE.StartCacheReadTokens,
					"cacheCreateTokens": stat.SSE.StartCacheCreateTokens,
				}
			}
			if stat.SSE.GotFinalUsage {
				sseMap["usageFinal"] = map[string]any{
					"inputTokens":       stat.SSE.FinalInputTokens,
					"outputTokens":      stat.SSE.FinalOutputTokens,
					"cacheReadTokens":   stat.SSE.FinalCacheReadTokens,
					"cacheCreateTokens": stat.SSE.FinalCacheCreateTokens,
				}
			}
		}
		// Protocol-fidelity fingerprints: session-level tells that the relay unpacks
		// and re-serializes the Anthropic protocol rather than forwarding it. These
		// are NOT verdict input — they fire on healthy and broken streams alike — but
		// they let --analyze report that the relay's stop_reason and usage are its own
		// assertions, not the upstream's. Only non-default values are emitted, to keep
		// the record quiet when a stream looks like a faithful forward.
		if stat.SSE.IDShape != "" {
			sseMap["idShape"] = stat.SSE.IDShape
		}
		if stat.SSE.MissingStopSeq {
			sseMap["missingStopSeq"] = true
		}
		if stat.SSE.KeysAlphabetical() {
			sseMap["keysAlphabetical"] = true
		}
		if stat.SSE.SawPing {
			sseMap["sawPing"] = true
		}
		// echoSuspected: the model transcribed a forged tool result into its own
		// answer text (the "user Tool results:" phenomenon). This is a session-level
		// annotation, never a verdict — the stream closed clean and end_turn is
		// correct. Only the boolean is logged, never the scanned text, so it holds
		// under MON_BODY=meta.
		if stat.SSE.EchoSuspected() {
			sseMap["echoSuspected"] = true
		}
		// shortAnswer: a clean end_turn with a real but very short answer and no
		// tool call. A weak signal — a terse reply is normal — so it is logged for
		// the report to correlate, never a verdict on its own.
		if stat.SSE.ShortAnswer() {
			sseMap["shortAnswer"] = true
		}
		m["sse"] = sseMap
	}
	if stat.IsCountTokens {
		m["countTokens"] = stat.CountTokens
	}
	if stat.BodySample != "" {
		m["bodySample"] = stat.BodySample
	}
	if stat.ReqSample != "" {
		m["reqSample"] = stat.ReqSample
	}
	p.Log.Event(m)

	// Human-readable line for both the console and the .log file.
	icon, label, cause := diag.VerdictZH(stat.Verdict)
	dur := float64(stat.DurationMS) / 1000
	kb := float64(stat.BytesDown) / 1024
	// Compact detail tail: how many SSE events, last one seen, stall count.
	detail := ""
	if stat.SSE != nil {
		detail = fmt.Sprintf("，收到%d个事件，最后=%s", stat.SSE.Events, dashIfEmpty(stat.SSE.LastType))
	}
	if len(stat.Stalls) > 0 {
		detail += fmt.Sprintf("，卡顿%d次", len(stat.Stalls))
	}
	if stat.SSE != nil {
		if tools := stat.SSE.ToolSummary(); tools != "" {
			detail += fmt.Sprintf("，工具调用=[%s]", tools)
		}
		if toks := stat.SSE.TokenSummary(); toks != "" {
			detail += fmt.Sprintf("，token[%s]", toks)
		}
	}
	if stat.IsCountTokens && stat.CountTokens > 0 {
		detail += fmt.Sprintf("，计数=%d", stat.CountTokens)
	}
	line := fmt.Sprintf("%s #%d %s  用时%.1fs 收到%.1fKB%s — %s",
		icon, stat.ID, label, dur, kb, detail, cause)
	logx.Say("%s", line)
	p.Log.Human(line)
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "无"
	}
	return s
}

// sampleHeadTail returns a bounded sample of s that keeps BOTH its head and its
// tail, with a self-describing marker naming how many bytes were dropped in
// between. Single-ended sampling loses whichever end it omits: a request body cut
// to its head hides the current user turn (the tail), a response body cut to its
// tail hides the error type or message_start (the head). For anything longer than
// head+tail we keep both ends and state exactly what's missing, so a reader never
// mistakes a truncated sample for the whole body. Slicing is nudged to UTF-8 rune
// boundaries so a multibyte character is never split. When s fits, it's returned
// whole with no marker — the absence of the marker is itself the signal that
// nothing was dropped.
func sampleHeadTail(s string, head, tail int) string {
	if len(s) <= head+tail {
		return s
	}
	h := headBytes(s, head)
	t := tailBytes(s, tail)
	omitted := len(s) - len(h) - len(t)
	return h + fmt.Sprintf("\n…[中间省略 %d 字节]…\n", omitted) + t
}

// headBytes returns the longest prefix of s that is at most n bytes and ends on a
// UTF-8 rune boundary, so the slice never splits a multibyte character.
func headBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// tailBytes returns the longest suffix of s that is at most n bytes and starts on
// a UTF-8 rune boundary, so the slice never splits a multibyte character.
func tailBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	start := len(s) - n
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}

func writeGatewayError(client net.Conn) {
	client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
}

// isEventStream reports whether a Content-Type marks an SSE stream. The header
// may carry parameters ("text/event-stream; charset=utf-8"), so match the media
// type only. An empty or absent Content-Type is not a stream.
func isEventStream(ct string) bool {
	mt := ct
	if i := strings.IndexByte(mt, ';'); i >= 0 {
		mt = mt[:i]
	}
	return strings.EqualFold(strings.TrimSpace(mt), "text/event-stream")
}

// isHopByHop reports whether a header is connection-specific and must not be
// forwarded. We also drop Content-Length/Transfer-Encoding because we re-frame
// the body as close-delimited.
func isHopByHop(h string) bool {
	switch strings.ToLower(h) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"te", "trailer", "transfer-encoding", "upgrade", "content-length":
		return true
	}
	return false
}
