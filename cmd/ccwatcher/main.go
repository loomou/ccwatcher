package main

// ccwatcher (Go) — a single-binary decrypting proxy that diagnoses
// Claude Code stream disconnects ("断流") through a third-party relay.
//
// One command does everything:
//   1. Derive the relay host from ANTHROPIC_BASE_URL (or MON_TARGET).
//   2. Self-heal certs: (re)sign the leaf if its SAN != that host.
//   3. Run a CONNECT proxy that decrypts the relay host locally, tunnels the
//      rest untouched, and records how each SSE response stream ends.
//   4. Optionally launch `claude` with HTTPS_PROXY + NODE_EXTRA_CA_CERTS set.
//
// Usage:
//   ccwatcher --target k40.example.com   # start proxy for that relay, run claude
//   ccwatcher --target host:port         # non-443 relay port
//   ccwatcher                            # derive target from ANTHROPIC_BASE_URL
//   ccwatcher --no-claude                # just the proxy (set the two env vars yourself)
//   ccwatcher --analyze                  # print a report from today's log and exit
//
// Target precedence: --target flag > MON_TARGET env > ANTHROPIC_BASE_URL.
// Switch relays by passing a new --target — the cert re-signs itself.
//
// Package layout:
//   cmd/ccwatcher   — flag parsing and process startup wiring (this file)
//   internal/config — configuration and relay-target resolution
//   internal/certs  — local CA + leaf cert management (self-healing)
//   internal/logx   — dual .jsonl + human-readable .log writer
//   internal/diag   — SSE parsing, per-connection stats, verdict classification
//   internal/proxy  — the CONNECT proxy, idle-stall watcher, reachability probe
//   internal/report — the --analyze report generator

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"ccwatcher/internal/certs"
	"ccwatcher/internal/config"
	"ccwatcher/internal/logx"
	"ccwatcher/internal/proxy"
	"ccwatcher/internal/report"
)

// version is stamped at build time via -ldflags "-X main.version=<tag>". It
// stays "dev" for a plain `go build`, so a binary always reports where it came
// from — a released artifact prints its tag, a local build prints "dev".
var version = "dev"

func main() {
	rawArgs := os.Args[1:]

	// --version prints the build version and exits, before any other work.
	// Only the long form is claimed: -v is left for pass-through to claude.
	for _, a := range rawArgs {
		if a == "--version" {
			fmt.Printf("ccwatcher %s\n", version)
			return
		}
	}

	// Parse our own flags and strip them out; whatever remains is passed through
	// to claude. Each tunable has both a "--flag value" and a "--flag=value" form.
	// The boolean --no-claude/--analyze take no value; --env-file names a dotenv
	// file to load (default ".env" in the working dir). Unrecognized args pass
	// through to claude untouched.
	runClaude := true
	analyze := false
	envFile := ".env"
	var fl config.Flags
	// strFlags maps each value-taking flag name to where its value lands.
	strFlags := map[string]*string{
		"--target":        &fl.Target,
		"--port":          &fl.Port,
		"--target-port":   &fl.TargetPrt,
		"--stall-ms":      &fl.StallMS,
		"--probe-ms":      &fl.ProbeMS,
		"--body":          &fl.BodyMode,
		"--log-dir":       &fl.LogDir,
		"--log-max-mb":    &fl.LogMaxMB,
		"--log-keep-days": &fl.LogKeepDays,
		"--env-file":      &envFile,
	}
	var passArgs []string
	for i := 0; i < len(rawArgs); i++ {
		a := rawArgs[i]
		switch {
		case a == "--analyze":
			analyze = true
		case a == "--no-claude":
			runClaude = false
		case a == "--probe":
			fl.Probe = "true"
		case strings.HasPrefix(a, "--probe="):
			fl.Probe = strings.TrimPrefix(a, "--probe=")
		default:
			// Try "--flag=value" then "--flag value" for every known string flag.
			matched := false
			for name, dst := range strFlags {
				if a == name {
					if i+1 < len(rawArgs) {
						*dst = rawArgs[i+1]
						i++
					}
					matched = true
					break
				}
				if strings.HasPrefix(a, name+"=") {
					*dst = strings.TrimPrefix(a, name+"=")
					matched = true
					break
				}
			}
			if !matched {
				passArgs = append(passArgs, a)
			}
		}
	}

	// Load .env before resolving config so file values back the env vars. Real
	// environment variables and explicit flags still win over the file.
	if err := config.LoadDotEnv(envFile); err != nil {
		fmt.Fprintf(os.Stderr, "[ccwatcher] env file %s: %v\n", envFile, err)
		os.Exit(1)
	}

	cfg, src, err := config.Load(fl)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ccwatcher] %v\n", err)
		os.Exit(1)
	}

	if analyze {
		report.Run(cfg.LogDir, passArgs)
		return
	}

	logx.Say("relay target : %s:%d  (from %s)", cfg.Target, cfg.TargetPrt, src)

	// 1. self-heal certs
	cp, err := certs.EnsureCerts(cfg.Target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ccwatcher] cert error: %v\n", err)
		os.Exit(1)
	}
	reused := "reused"
	if cp.Resigned {
		reused = "re-signed for this host"
	}
	logx.Say("certs ready  : leaf SAN=%s (%s)", cfg.Target, reused)

	cert, err := tls.LoadX509KeyPair(cp.LeafCert, cp.LeafKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ccwatcher] load leaf: %v\n", err)
		os.Exit(1)
	}

	lg, logPath, err := logx.NewWithOptions(cfg.LogDir, logx.Options{
		MaxBytes: int64(cfg.LogMaxMB) * 1024 * 1024,
		KeepDays: cfg.LogKeepDays,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ccwatcher] log: %v\n", err)
		os.Exit(1)
	}
	defer lg.Close()

	p := &proxy.Proxy{
		Cfg:    cfg,
		Log:    lg,
		TLSCfg: &tls.Config{Certificates: []tls.Certificate{cert}},
	}

	addr := fmt.Sprintf("127.0.0.1:%d", cfg.Port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ccwatcher] port %d in use? %v\n", cfg.Port, err)
		os.Exit(1)
	}

	srv := &http.Server{Handler: p}
	go srv.Serve(ln)
	logx.Say("proxy up on http://%s  (decrypting %s, body=%s)", addr, cfg.Target, cfg.BodyMode)
	logx.Say("logging to %s", logPath)

	stopProbe := make(chan struct{})
	if cfg.Probe {
		go p.ProbeLoop(stopProbe)
		logx.Say("reachability probe: on (every %dms)", cfg.ProbeMS)
	}

	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", cfg.Port)
	var claudeCmd *exec.Cmd
	if runClaude {
		logx.Say("launching claude through the proxy...")
		// passArgs already has our own flags (--target/--no-claude) stripped out.
		claudeCmd = exec.Command("claude", passArgs...)
		claudeCmd.Env = append(os.Environ(),
			"HTTPS_PROXY="+proxyURL,
			"HTTP_PROXY="+proxyURL,
			"NODE_EXTRA_CA_CERTS="+cp.CACert,
		)
		claudeCmd.Stdin = os.Stdin
		claudeCmd.Stdout = os.Stdout
		claudeCmd.Stderr = os.Stderr
		if err := claudeCmd.Start(); err != nil {
			logx.Say("could not launch claude (%v); falling back to proxy-only.", err)
			claudeCmd = nil
		}
	}
	if claudeCmd == nil && runClaude {
		runClaude = false
	}
	if !runClaude {
		logx.Say("proxy only. In another shell set:")
		logx.Say("  $env:HTTPS_PROXY = \"%s\"", proxyURL)
		logx.Say("  $env:NODE_EXTRA_CA_CERTS = \"%s\"", cp.CACert)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	done := make(chan struct{})
	if claudeCmd != nil {
		go func() {
			claudeCmd.Wait()
			close(done)
		}()
	}

	select {
	case <-sig:
		logx.Say("shutting down...")
	case <-done:
		logx.Say("claude exited; stopping proxy.")
	}
	close(stopProbe)
	srv.Close()
}
