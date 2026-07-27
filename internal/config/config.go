// Package config resolves the runtime configuration and the relay target.
//
// The monitor never hardcodes a relay domain: the target is derived, in
// priority order, from the --target flag, the MON_TARGET env var, or
// ANTHROPIC_BASE_URL (what Claude Code uses).
package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config holds every tunable the proxy and its helpers read at startup.
type Config struct {
	Port      int
	Target    string
	TargetPrt int
	StallMS   int
	ProbeMS   int
	BodyMode  string // "full" | "meta"
	LogDir    string
}

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envStr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// ResolveTarget picks the relay host/port with this precedence:
//   1. the --target CLI flag (explicit, highest priority)
//   2. MON_TARGET / MON_TARGET_PORT env vars
//   3. ANTHROPIC_BASE_URL (what Claude Code uses)
// No hardcoded relay default: fail loudly rather than monitor a stale domain.
// flagTarget may be "host" or "host:port" (or a full URL); empty means unset.
func ResolveTarget(flagTarget string) (host string, port int, src string, err error) {
	h := ""
	p := ""

	if flagTarget != "" {
		h, p = parseTarget(flagTarget)
		src = "--target"
	}
	if h == "" {
		h = os.Getenv("MON_TARGET")
		if h != "" {
			src = "MON_TARGET"
			p = os.Getenv("MON_TARGET_PORT")
		}
	}
	if h == "" {
		if base := os.Getenv("ANTHROPIC_BASE_URL"); base != "" {
			u, perr := url.Parse(base)
			if perr == nil && u.Hostname() != "" {
				h = u.Hostname()
				src = "ANTHROPIC_BASE_URL"
				if u.Port() != "" {
					p = u.Port()
				} else if u.Scheme == "http" {
					p = "80"
				} else {
					p = "443"
				}
			}
		}
	}
	if h == "" {
		return "", 0, "", fmt.Errorf("cannot determine relay host: pass --target <host>, or set MON_TARGET / ANTHROPIC_BASE_URL")
	}
	pn := 443
	if p != "" {
		if n, cerr := strconv.Atoi(p); cerr == nil {
			pn = n
		}
	}
	return h, pn, src, nil
}

// parseTarget accepts "host", "host:port", "https://host", or "https://host:port"
// and returns (host, port). port is "" if not present.
func parseTarget(s string) (string, string) {
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return u.Hostname(), u.Port()
		}
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		return h, p
	}
	return s, ""
}

// Load resolves the target and fills in the rest of the config from env vars
// (with sensible defaults). src reports where the target came from.
func Load(flagTarget string) (Config, string, error) {
	host, port, src, err := ResolveTarget(flagTarget)
	if err != nil {
		return Config{}, "", err
	}
	dir, _ := os.Getwd()
	return Config{
		Port:      envInt("MON_PORT", 8888),
		Target:    host,
		TargetPrt: port,
		StallMS:   envInt("MON_STALL_MS", 15000),
		ProbeMS:   envInt("MON_PROBE_MS", 5000),
		BodyMode:  envStr("MON_BODY", "full"),
		LogDir:    envStr("MON_LOG_DIR", filepath.Join(dir, "logs")),
	}, src, nil
}
