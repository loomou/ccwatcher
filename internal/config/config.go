// Package config resolves the runtime configuration and the relay target.
//
// The monitor never hardcodes a relay domain: the target is derived, in
// priority order, from the --target flag, the MON_TARGET env var, or
// ANTHROPIC_BASE_URL (what Claude Code uses).
package config

import (
	"bufio"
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
	Probe     bool   // run the periodic reachability probe (default off)
	BodyMode  string // "full" | "meta"
	LogDir    string

	// Log rotation and retention, so a long watch cannot grow one file without
	// bound. LogMaxMB rotates the active file once it passes that size (0 = never);
	// LogKeepDays deletes logs older than that at startup (0 = keep everything).
	LogMaxMB    int
	LogKeepDays int
}

// Flags carries the command-line overrides for each tunable. Every field is a
// string with "" meaning "not passed", so an unset flag falls through to the env
// var (which may itself come from a .env file) and finally the built-in default.
type Flags struct {
	Target    string
	Port      string
	StallMS   string
	ProbeMS   string
	Probe     string
	BodyMode  string
	LogDir    string
	TargetPrt string

	LogMaxMB    string
	LogKeepDays string
}

// LoadDotEnv reads a KEY=VALUE file and sets any variable not already present in
// the real environment. Real environment variables always win over the file, which
// is standard dotenv behavior. Blank lines and lines starting with '#' are skipped,
// a leading "export " is tolerated, and matching single/double quotes around the
// value are stripped. A missing file is not an error.
func LoadDotEnv(path string) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		if key == "" {
			continue
		}
		if _, ok := os.LookupEnv(key); ok {
			continue // real environment wins over the file
		}
		os.Setenv(key, unquote(strings.TrimSpace(line[eq+1:])))
	}
	return sc.Err()
}

// unquote strips a single pair of matching surrounding quotes, if present.
func unquote(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// pick returns the flag value if set, else the env var, else the default.
func pick(flagVal, envKey, def string) string {
	if flagVal != "" {
		return flagVal
	}
	if v := os.Getenv(envKey); v != "" {
		return v
	}
	return def
}

// pickInt is pick for integer tunables; a non-numeric flag or env value falls
// through to the next source rather than silently becoming zero.
func pickInt(flagVal, envKey string, def int) int {
	if flagVal != "" {
		if n, err := strconv.Atoi(flagVal); err == nil {
			return n
		}
	}
	if v := os.Getenv(envKey); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// pickBool resolves a boolean tunable with the same flag > env > default precedence
// as pick/pickInt. Accepted true values are "1", "true", "yes", "on" (case-insensitive);
// anything else that is non-empty counts as false. An empty flag/env falls through.
func pickBool(flagVal, envKey string, def bool) bool {
	if flagVal != "" {
		return parseBool(flagVal)
	}
	if v := os.Getenv(envKey); v != "" {
		return parseBool(v)
	}
	return def
}

func parseBool(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// ResolveTarget picks the relay host/port with this precedence:
//  1. the --target CLI flag (explicit, highest priority)
//  2. MON_TARGET / MON_TARGET_PORT env vars (which may come from a .env file)
//  3. ANTHROPIC_BASE_URL (what Claude Code uses)
//
// No hardcoded relay default: fail loudly rather than monitor a stale domain.
// flagTarget may be "host" or "host:port" (or a full URL); empty means unset.
// flagPort, when non-empty, overrides the port from any source above.
func ResolveTarget(flagTarget, flagPort string) (host string, port int, src string, err error) {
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
		return "", 0, "", fmt.Errorf("cannot determine relay host: pass --target <host>, set MON_TARGET / ANTHROPIC_BASE_URL, or put them in a .env file")
	}
	// An explicit --target-port flag wins over the port from any source.
	if flagPort != "" {
		p = flagPort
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

// Load resolves the target and fills in the rest of the config. Each tunable is
// taken from its command-line flag if set, else its env var (which may come from
// a .env file loaded earlier), else a built-in default. src reports where the
// target came from.
func Load(f Flags) (Config, string, error) {
	host, port, src, err := ResolveTarget(f.Target, f.TargetPrt)
	if err != nil {
		return Config{}, "", err
	}
	dir, _ := os.Getwd()
	return Config{
		Port:      pickInt(f.Port, "MON_PORT", 8888),
		Target:    host,
		TargetPrt: port,
		StallMS:   pickInt(f.StallMS, "MON_STALL_MS", 15000),
		ProbeMS:   pickInt(f.ProbeMS, "MON_PROBE_MS", 5000),
		Probe:     pickBool(f.Probe, "MON_PROBE", false),
		BodyMode:  pick(f.BodyMode, "MON_BODY", "full"),
		LogDir:    pick(f.LogDir, "MON_LOG_DIR", filepath.Join(dir, "logs")),

		LogMaxMB:    pickInt(f.LogMaxMB, "MON_LOG_MAX_MB", 32),
		LogKeepDays: pickInt(f.LogKeepDays, "MON_LOG_KEEP_DAYS", 7),
	}, src, nil
}
