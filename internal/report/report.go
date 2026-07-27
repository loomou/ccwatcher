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
	"path/filepath"
	"sort"
	"strings"
	"time"

	"ccwatcher/internal/diag"
)

type logEvent struct {
	Event      string      `json:"event"`
	TS         string      `json:"ts"`
	ID         int         `json:"id"`
	Host       string      `json:"host"`
	Verdict    string      `json:"verdict"`
	DurationMS int64       `json:"durationMs"`
	BytesDown  int64       `json:"bytesDown"`
	ClosedBy   string      `json:"closedBy"`
	Error      string      `json:"error"`
	Stalls     []any       `json:"stalls"`
	SSE        *sseLogView `json:"sse"`
	Err        string      `json:"err"`
	TotalMS    float64     `json:"totalMs"`
}

type sseLogView struct {
	Events     int    `json:"events"`
	LastType   string `json:"lastType"`
	GotStop    bool   `json:"gotStop"`
	StopReason string `json:"stopReason"`
}

type kv struct {
	k string
	n int
}

// Run resolves the log file (explicit path, else today's under logDir) and
// prints the report. args is the raw CLI tail so an explicit path after
// --analyze can be honored.
func Run(logDir string, args []string) {
	file := ""
	for i, a := range args {
		if a == "--analyze" && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			file = args[i+1]
		}
	}
	if file == "" {
		day := time.Now().UTC().Format("2006-01-02")
		file = filepath.Join(logDir, fmt.Sprintf("ccwatcher-%s.jsonl", day))
	}

	f, err := os.Open(file)
	if err != nil {
		fmt.Fprintf(os.Stderr, "no log file: %s\n", file)
		os.Exit(1)
	}
	defer f.Close()

	var closes, stalls, probes, probeFails []logEvent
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
	fmt.Printf("log: %s\n", file)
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

	// Suspected disconnects.
	var suspicious []logEvent
	for _, c := range primaryCloses {
		bad := len(c.Stalls) > 0 ||
			strings.Contains(c.Verdict, "reset") ||
			strings.Contains(c.Verdict, "timeout") ||
			strings.Contains(c.Verdict, "error") ||
			strings.Contains(c.Verdict, "truncated") ||
			strings.Contains(c.Verdict, "stalled") ||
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
	fmt.Println("  clean_stop:end_turn               : normal, complete response (relay sent a proper stop_reason).")
	fmt.Println("  clean_stop:max_tokens             : hit the output token cap — not a disconnect, raise max_tokens.")
	fmt.Println("  sse_error:<type>                  : relay sent an explicit SSE error event (see bodySample).")
	fmt.Println("  server_reset / stalled_then_reset : upstream dropped the stream — server or network side.")
	fmt.Println("  stalled_then_close                : stream went idle then ended — classic 断流.")
	fmt.Println("  timeout                           : connection idle-timed out — network path or middlebox.")
	fmt.Println("  client_closed_first               : Claude Code / you closed it (normal, or a client-side abort).")
	fmt.Println("  http_error:<code>                 : relay/upstream returned an HTTP error status (429=rate-limit, 5xx=gateway/upstream; see bodySample).")
	fmt.Println("\nIf probe failures coincide with disconnects, the cause is your network path.")
	fmt.Println("If probes stay healthy but streams get truncated/reset, the cause is upstream (relay or its origin).")
}
