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
}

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
			// A relay that mis-reads the upstream stream (Kiro-Go #145/#146) can
			// forge a clean message_stop+end_turn after delivering no real answer,
			// or after splitting a tool call so its arguments don't parse. These
			// look "clean" by stop_reason alone, so inspect the payload: a normal
			// end_turn that carried neither answer text nor a tool call — only
			// thinking, or nothing — is the fingerprint of a forged completion.
			if c.SSE.AnyToolArgsInvalid() {
				return "tool_args_incomplete"
			}
			if c.SSE.StopReason == "end_turn" && !c.SSE.HasAnswer() {
				return "stop_no_answer"
			}
			return "clean_stop:" + c.SSE.StopReason
		}
		// A long idle gap before the end is the more specific, more useful signal
		// (the classic hang-then-die 断流), so it wins over a bare truncation.
		if hadStall {
			return "stalled_then_close"
		}
		if c.UpstrEnded && !c.SSE.GotStop {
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
		return "⚠", "疑似断流·假收尾", "流带了结束事件(end_turn)却只有思考、没有正文也没有工具调用——中转可能把上游截断的流伪造成了正常收尾(Kiro-Go #146)"
	case verdict == "tool_args_incomplete":
		return "⚠", "疑似断流·工具参数残缺", "工具调用带了非空参数但 JSON 解析失败——中转可能把工具参数流拆断或截断了(Kiro-Go #145)"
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
