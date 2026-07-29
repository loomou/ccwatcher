package diag

// Per-connection statistics and the verdict classifier. classify() turns the
// observed facts of one connection (status, stream shape, stalls, how it closed)
// into a single verdict code; VerdictZH renders that code as a human-readable
// Chinese line telling you whether — and why — it was a 断流.

import (
	"strconv"
	"strings"
)

// ConnStat holds everything observed about one proxied connection. Fields are
// exported so the proxy can populate them and the report package can read them.
type ConnStat struct {
	ID         int
	Host       string
	Method     string
	Path       string
	Status     int
	TTFBMS     int64
	DurationMS int64
	BytesUp    int64
	BytesDown  int64
	Stalls     []map[string]int64
	SSE        *SSEState
	ClosedBy   string
	Reason     string
	ErrStr     string
	UpstrEnded bool
	IsStream   bool
	Verdict    string
	BodySample string
	ReqSample  string

	// count_tokens endpoint: a POST /v1/messages/count_tokens returns a plain
	// {"input_tokens": N} JSON body (not an SSE stream). N is what Claude Code
	// asks the relay for when deciding whether the context is full enough to
	// auto-compact, so we record it separately from streaming usage.
	IsCountTokens bool
	CountTokens   int

	// IsNonStream marks a /v1/messages call that came back as one plain JSON
	// message ("stream":false) rather than an SSE stream. Such a response is
	// complete without ever sending message_stop, so it must not be judged by
	// stream shape — that would report every successful call as a 断流.
	IsNonStream bool
}

// StreamWindowMS is the time the body actually spent streaming: total duration
// minus time-to-first-byte. For a genuine token-by-token stream this is most of
// the wall time (the model produces text as it goes); for a relay that buffered
// the whole upstream response and then flushed it in one burst, the window
// collapses to near zero — the bytes all arrived at once. Returns 0 when either
// timestamp is missing rather than a negative window.
func (c *ConnStat) StreamWindowMS() int64 {
	if c.TTFBMS <= 0 || c.DurationMS <= 0 || c.DurationMS < c.TTFBMS {
		return 0
	}
	return c.DurationMS - c.TTFBMS
}

// BufferedStream reports whether a streaming response arrived as one buffered
// burst rather than progressively: a non-trivial body (bytesDown over the
// threshold) delivered inside a stream window under 200ms. This is the
// fingerprint of a relay that collected the entire upstream response and then
// replayed it as "streaming" — the client sees a stream that never actually
// streamed, which defeats incremental rendering and hides upstream stalls.
//
// This is NOT a disconnect and must never enter the verdict or the suspected
// list: the response is complete and correct, only its timing is fake. It is a
// report-level hint only. The byte floor keeps tiny responses (which legitimately
// arrive in one read) from tripping it.
func (c *ConnStat) BufferedStream() bool {
	if !c.IsStream || c.BytesDown <= bufferedByteFloor {
		return false
	}
	w := c.StreamWindowMS()
	return w > 0 && w < bufferedWindowMS
}

// bufferedByteFloor / bufferedWindowMS bound BufferedStream: a response must
// carry more than 512 bytes yet stream for under 200ms to look buffered. Below
// the byte floor a single read is normal; above the window a stream is plausibly
// progressive.
const (
	bufferedByteFloor = 512
	bufferedWindowMS  = 200
)

// Classify turns the observed facts of one connection into a verdict code.
func (c *ConnStat) Classify() string {
	if c.SSE != nil && c.SSE.ErrorType != "" {
		return "sse_error:" + c.SSE.ErrorType
	}
	// A non-2xx/3xx status is a hard HTTP error (relay or upstream rejected the
	// request outright). This wins over the stream-shape checks below: an error
	// response never carries a valid message_stop, so it must not be mistaken for
	// a clean or merely-truncated stream.
	if c.Status >= 400 {
		return "http_error:" + strconv.Itoa(c.Status)
	}
	// count_tokens is a plain request/response, not a stream: a 2xx with a body
	// is a complete answer. It must never fall through to the stream-shape checks
	// below, which would otherwise flag it as truncated_no_stop for lacking a
	// message_stop it was never going to send.
	if c.IsCountTokens {
		if c.UpstrEnded || c.CountTokens > 0 {
			return "count_tokens_ok"
		}
		if c.ClosedBy == "client" {
			return "client_closed_first"
		}
		return "count_tokens_incomplete"
	}
	if c.ClosedBy == "client" && !c.UpstrEnded {
		return "client_closed_first"
	}
	// A non-streaming /v1/messages call ("stream":false) returns one plain JSON
	// message and never sends message_stop, so it must not be judged by stream
	// shape. Reaching upstream EOF with a 2xx means the whole body arrived.
	if c.IsNonStream {
		if c.UpstrEnded {
			return "non_stream_ok"
		}
		return "non_stream_incomplete"
	}
	hadStall := len(c.Stalls) > 0
	if strings.Contains(c.ErrStr, "reset") || strings.Contains(c.ErrStr, "ECONNRESET") {
		if hadStall {
			return "stalled_then_reset"
		}
		return "server_reset"
	}
	if strings.Contains(c.ErrStr, "timeout") {
		return "timeout"
	}
	if c.IsStream && c.SSE != nil {
		// A stream that stalled then recovered and finished cleanly still counts
		// as clean, so check for a proper stop first.
		if c.SSE.GotStop && c.SSE.StopReason != "" {
			// A relay that mis-reads the upstream stream can forge a clean
			// message_stop after delivering no real answer, or after mangling a tool
			// call. Such a stream looks clean by stop_reason alone, so inspect the
			// payload before trusting it. Ordered most-certain first.
			if c.SSE.AnyToolArgsInvalid() {
				return "tool_args_incomplete"
			}
			// stop_reason=tool_use with no tool_use block at all is self-contradictory:
			// the stream claims it stopped to call a tool but never named one.
			if c.SSE.StopReason == "tool_use" && len(c.SSE.ToolOrder) == 0 {
				return "tool_use_no_tool"
			}
			// A named tool whose arguments came through empty lost its argument
			// stream. Some no-argument tools legitimately take {}, so this is a
			// weaker signal than the above — but worth surfacing rather than hiding.
			if c.SSE.StopReason == "tool_use" && c.SSE.AnyToolArgsEmpty() {
				return "tool_args_empty"
			}
			if c.SSE.StopReason == "end_turn" && !c.SSE.HasAnswer() {
				return "stop_no_answer"
			}
			// end_turn but the answer text stops on a dangling marker (a colon,
			// a comma, "here's the") with no tool call to follow — a sentence cut
			// mid-thought that end_turn then declared complete. A real end_turn
			// lands on terminal punctuation or hands off to a tool; a dangling one
			// is the fingerprint of an upstream truncation the relay reforged into
			// a clean stop. The report reports 2/272 hit here, 0 false positives.
			if c.SSE.StopReason == "end_turn" && len(c.SSE.ToolOrder) == 0 && c.SSE.DanglingText() {
				return "forged_stop:dangling_text"
			}
			return "clean_stop:" + c.SSE.StopReason
		}
		// The end event arrived but no stop_reason ever did. A real Anthropic stream
		// always carries one in message_delta, so the stream was assembled wrong:
		// the terminator survived while the metadata that explains it did not.
		if c.SSE.GotStop {
			return "stop_no_reason"
		}
		// A long idle gap before the end is the more specific, more useful signal
		// (the classic hang-then-die 断流), so it wins over a bare truncation.
		if hadStall {
			return "stalled_then_close"
		}
		if c.UpstrEnded {
			return "truncated_no_stop" // relay ended stream with no message_stop
		}
	}
	if hadStall {
		return "stalled_then_close"
	}
	if c.Reason != "" {
		return c.Reason
	}
	return "unknown"
}

// VerdictZH turns a verdict code into a short human-readable Chinese line:
// an icon (是否是断流一眼可辨), a label, and a plain-language cause.
func VerdictZH(verdict string) (icon, label, cause string) {
	switch {
	case strings.HasPrefix(verdict, "clean_stop:"):
		reason := strings.TrimPrefix(verdict, "clean_stop:")
		if reason == "max_tokens" {
			return "✔", "正常(触顶)", "回答完整，但达到输出长度上限，可调大 max_tokens"
		}
		return "✔", "正常", "回答完整收尾（stop_reason=" + reason + "）"
	case verdict == "stop_no_answer":
		return "⚠", "疑似断流·假收尾", "流带了结束事件(end_turn)却只有思考、没有正文也没有工具调用——中转可能把上游截断的流伪造成了正常收尾"
	case verdict == "forged_stop:dangling_text":
		return "⚠", "疑似断流·截断被伪造成收尾", "回答正文停在了一个悬空标记上（冒号、逗号等），后面既没有内容也没有工具调用，end_turn 却说结束了——像是上游截断被中转伪造成了正常收尾"
	case verdict == "tool_args_incomplete":
		return "⚠", "疑似断流·工具参数残缺", "工具调用带了非空参数但 JSON 解析失败——中转可能把工具参数流拆断或截断了"
	case verdict == "tool_use_no_tool":
		return "⚠", "疑似断流·假工具收尾", "流声称因调用工具而结束(tool_use)却没有任何工具块——自相矛盾，中转很可能伪造了收尾"
	case verdict == "tool_args_empty":
		return "⚠", "疑似断流·工具参数为空", "工具有名字但参数是空的——参数流可能被丢掉了（少数无参工具本就为空，需结合工具名判断）"
	case verdict == "stop_no_reason":
		return "⚠", "疑似断流·收尾缺元数据", "收到了结束事件但整个流没有 stop_reason——中转拼装流时丢掉了说明结束原因的那部分"
	case verdict == "non_stream_ok":
		return "✔", "正常(非流式)", "非流式请求完整返回——不发结束事件是正常的"
	case verdict == "non_stream_incomplete":
		return "✖", "断流·响应体不全", "非流式响应在读完前就断了——响应体不完整"
	case verdict == "count_tokens_ok":
		return "✔", "计数正常", "count_tokens 正常返回——这是 Claude Code 判断是否自动压缩的依据"
	case verdict == "count_tokens_incomplete":
		return "✖", "计数未完成", "count_tokens 响应未拿到 input_tokens——计数缺失会影响自动压缩判断"
	case verdict == "truncated_no_stop":
		return "✖", "断流·中转截断", "中转提前结束了数据流，没发结束事件——中转的问题"
	case verdict == "stalled_then_close":
		return "✖", "断流·卡死后断开", "数据流中途卡住不动，随后被断开——典型的静默断流"
	case verdict == "stalled_then_reset":
		return "✖", "断流·卡死后复位", "卡住后连接被强制复位（RST）——上游或中间网络设备"
	case verdict == "server_reset":
		return "✖", "断流·连接被复位", "连接被对端强制复位（RST）——上游或网络路径"
	case verdict == "timeout":
		return "✖", "断流·超时", "连接空闲超时——网络路径或中间设备"
	case strings.HasPrefix(verdict, "sse_error:"):
		return "✖", "断流·中转报错", "中转发回了错误事件：" + strings.TrimPrefix(verdict, "sse_error:")
	case strings.HasPrefix(verdict, "http_error:"):
		code := strings.TrimPrefix(verdict, "http_error:")
		return "✖", "HTTP错误·" + code, HTTPErrorCause(code)
	case verdict == "client_closed_first":
		return "·", "客户端关闭", "Claude Code 或你主动关掉了连接（通常正常）"
	case verdict == "upstream_error":
		return "✖", "连接上游失败", "连不上中转——DNS/TCP/TLS 或中转宕机"
	case verdict == "upstream_end":
		return "✖", "断流·上游提前结束", "上游关闭了连接，但流没有正常收尾——中转或上游提前结束"
	case verdict == "client_write_error":
		return "·", "写回客户端失败", "往 Claude Code 回写数据时出错——客户端已经不再接收"
	case verdict == "unknown":
		return "?", "无法判定", "现有信息不足以判断——请查看 jsonl 里这条连接的完整记录"
	default:
		return "·", verdict, ""
	}
}

// HTTPErrorCause maps a non-2xx HTTP status to a plain-language cause, so the
// human-readable log tells you whether a 断流 was rate limiting, an upstream
// outage, an auth problem, or the relay itself failing.
func HTTPErrorCause(code string) string {
	switch code {
	case "401", "403":
		return "认证失败——token 失效或中转拒绝授权"
	case "413":
		return "请求体过大——上下文或工具结果超出中转/上游限制"
	case "429":
		return "被限流（429）——超出速率或额度，需等待或降频"
	case "500":
		return "上游服务器内部错误（500）"
	case "502":
		return "网关错误（502）——中转连不上上游或上游返回异常"
	case "503":
		return "服务不可用（503）——上游过载或中转下游宕机"
	case "504":
		return "网关超时（504）——中转等待上游超时"
	case "529":
		return "上游过载（529，Anthropic overloaded）——需重试"
	default:
		return "中转/上游返回 HTTP " + code + " 错误"
	}
}
