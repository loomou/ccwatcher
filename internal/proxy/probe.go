package proxy

// Health probe: an out-of-band TCP+TLS reachability check to the relay, run on a
// timer. Its purpose is to disambiguate 断流 — if probe failures coincide with a
// disconnect, the fault is the local network path; if probes stay healthy while
// streams truncate, the fault is upstream (the relay or its origin).

import (
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"time"

	"ccwatcher/internal/logx"
)

// ProbeLoop runs the reachability probe on a timer until stop is closed.
func (p *Proxy) ProbeLoop(stop <-chan struct{}) {
	lastBad := false
	for {
		select {
		case <-stop:
			return
		default:
		}
		r := p.probeOnce()
		p.Log.Event(r)
		if e, ok := r["err"]; ok {
			logx.Say("✖ 网络探测失败：连不到 %s（%v）", p.Cfg.Target, e)
			p.Log.Human(fmt.Sprintf("✖ 网络探测失败：连不到中转 %s（%v）——断流若与此同时发生，是你的网络问题", p.Cfg.Target, e))
			lastBad = true
		} else if lastBad {
			logx.Say("✔ 网络探测恢复：%s（TLS 握手 %vms）", p.Cfg.Target, r["tlsMs"])
			p.Log.Human(fmt.Sprintf("✔ 网络探测恢复：%s 可正常连通（TLS 握手 %vms）", p.Cfg.Target, r["tlsMs"]))
			lastBad = false
		}
		select {
		case <-stop:
			return
		case <-time.After(time.Duration(p.Cfg.ProbeMS) * time.Millisecond):
		}
	}
}

func (p *Proxy) probeOnce() map[string]any {
	res := map[string]any{"event": "probe", "host": p.Cfg.Target}
	t0 := time.Now()
	addr := net.JoinHostPort(p.Cfg.Target, strconv.Itoa(p.Cfg.TargetPrt))
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	raw, err := dialer.Dial("tcp", addr)
	res["tcpMs"] = time.Since(t0).Milliseconds()
	if err != nil {
		res["err"] = "tcp:" + err.Error()
		return res
	}
	t2 := time.Now()
	tc := tls.Client(raw, &tls.Config{ServerName: p.Cfg.Target})
	tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		res["err"] = "tls:" + err.Error()
		raw.Close()
		return res
	}
	res["tlsMs"] = time.Since(t2).Milliseconds()
	res["totalMs"] = time.Since(t0).Milliseconds()
	tc.Close()
	return res
}
