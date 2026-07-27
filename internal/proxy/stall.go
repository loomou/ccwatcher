package proxy

// stallWatcher detects a silently stuck stream: when no response bytes arrive
// for stallMS during an active stream, it records a stall — this catches a hung
// stream even when no connection close ever follows.

import (
	"fmt"
	"net/http"
	"sync"
	"time"

	"ccwatcher/internal/diag"
	"ccwatcher/internal/logx"
)

// stallWatcher fires when no response bytes arrive for stallMS during an active
// stream — this catches a silently stuck stream even if no close ever happens.
type stallWatcher struct {
	p     *Proxy
	stat  *diag.ConnStat
	start time.Time
	timer *time.Timer
	last  time.Time
	mu    sync.Mutex
	dead  bool
}

func newStallWatcher(p *Proxy, stat *diag.ConnStat, start time.Time) *stallWatcher {
	return &stallWatcher{p: p, stat: stat, start: start, last: time.Now()}
}

func (sw *stallWatcher) mark() {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	sw.last = time.Now()
	if sw.dead {
		return
	}
	d := time.Duration(sw.p.Cfg.StallMS) * time.Millisecond
	if sw.timer == nil {
		sw.timer = time.AfterFunc(d, sw.onIdle)
	} else {
		sw.timer.Reset(d)
	}
}

func (sw *stallWatcher) onIdle() {
	sw.mu.Lock()
	if sw.dead {
		sw.mu.Unlock()
		return
	}
	gap := time.Since(sw.last).Milliseconds()
	sw.stat.Stalls = append(sw.stat.Stalls, map[string]int64{
		"atMs":   time.Since(sw.start).Milliseconds(),
		"idleMs": gap,
	})
	lastType := ""
	if sw.stat.SSE != nil {
		lastType = sw.stat.SSE.LastType
	}
	sw.mu.Unlock()
	sw.p.Log.Event(map[string]any{
		"event": "stall", "id": sw.stat.ID, "host": sw.stat.Host,
		"idleMs": gap, "lastSseType": lastType,
	})
	line := fmt.Sprintf("⚠ 卡顿  #%d  已 %.1f 秒没有数据（最后事件：%s）",
		sw.stat.ID, float64(gap)/1000, lastType)
	logx.Say("%s", line)
	sw.p.Log.Human(line)
	sw.timer.Reset(time.Duration(sw.p.Cfg.StallMS) * time.Millisecond)
}

func (sw *stallWatcher) stop() {
	sw.mu.Lock()
	sw.dead = true
	if sw.timer != nil {
		sw.timer.Stop()
	}
	sw.mu.Unlock()
}

// StreamClient is a dedicated client for upstream relay calls. No timeout on the
// response body (SSE streams are long-lived); we detect stalls ourselves.
// Exported so tests can redirect its transport at a fake upstream.
var StreamClient = &http.Client{
	Timeout: 0,
	Transport: &http.Transport{
		Proxy:                 nil,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     false, // keep HTTP/1.1 so SSE framing is simple
	},
}
