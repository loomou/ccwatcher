package proxy

// End-to-end test of the socket path that unit tests can't cover: a client
// speaks CONNECT to the proxy, the proxy terminates TLS with our leaf cert,
// relays to a fake upstream that emits a partial SSE stream then closes with a
// clean FIN and NO message_stop (the silent 断流 case), and we assert the
// logged verdict is truncated_no_stop. This exercises the framing fix.

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ccwatcher/internal/certs"
	"ccwatcher/internal/config"
	"ccwatcher/internal/logx"
)

func TestEndToEnd_TruncatedNoStop(t *testing.T) {
	dir := t.TempDir()
	orig, _ := os.Getwd()
	os.Chdir(dir)        // ca/ and logs/ resolve under here
	defer os.Chdir(orig) // restore so Windows can remove the temp dir

	host := "relay.test.local"
	cp, err := certs.EnsureCerts(host)
	if err != nil {
		t.Fatalf("EnsureCerts: %v", err)
	}
	leaf, err := tls.LoadX509KeyPair(cp.LeafCert, cp.LeafKey)
	if err != nil {
		t.Fatalf("load leaf: %v", err)
	}

	// Fake upstream relay: TLS server using the same leaf cert (host matches).
	relayLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{leaf}})
	if err != nil {
		t.Fatalf("relay listen: %v", err)
	}
	defer relayLn.Close()
	relayPort := relayLn.Addr().(*net.TCPAddr).Port
	go func() {
		conn, err := relayLn.Accept()
		if err != nil {
			return
		}
		br := bufio.NewReader(conn)
		http.ReadRequest(br) // consume the request
		// Send a couple of legit SSE events, then FIN without message_stop.
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n")
		io.WriteString(conn, "event: message_start\ndata: {\"type\":\"message_start\"}\n\n")
		io.WriteString(conn, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"hel\"}}\n\n")
		time.Sleep(100 * time.Millisecond)
		conn.Close() // clean truncation
	}()

	lg, logPath, err := logx.New(filepath.Join(dir, "logs"))
	if err != nil {
		t.Fatalf("logger: %v", err)
	}
	defer lg.Close()

	p := &Proxy{
		Cfg: config.Config{
			Target: host, TargetPrt: relayPort,
			StallMS: 60000, ProbeMS: 600000, BodyMode: "full",
		},
		Log:    lg,
		TLSCfg: &tls.Config{Certificates: []tls.Certificate{leaf}},
	}

	// Redirect the proxy's upstream dial for `host` to our fake relay, and trust
	// our CA for that upstream TLS. Save/restore so other tests aren't affected.
	caPEM0, _ := os.ReadFile(cp.CACert)
	upPool := x509.NewCertPool()
	upPool.AppendCertsFromPEM(caPEM0)
	tr := StreamClient.Transport.(*http.Transport)
	origDial := tr.DialContext
	origTLS := tr.TLSClientConfig
	relayAddr := fmt.Sprintf("127.0.0.1:%d", relayPort)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, relayAddr)
	}
	tr.TLSClientConfig = &tls.Config{RootCAs: upPool, ServerName: host}
	defer func() { tr.DialContext = origDial; tr.TLSClientConfig = origTLS }()

	// Front proxy listener.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	defer proxyLn.Close()
	srv := &http.Server{Handler: p}
	go srv.Serve(proxyLn)
	defer srv.Close()
	proxyPort := proxyLn.Addr().(*net.TCPAddr).Port

	// Client: CONNECT to proxy, then TLS to `host`, trusting our CA.
	caPEM, _ := os.ReadFile(cp.CACert)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	raw, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer raw.Close()
	fmt.Fprintf(raw, "CONNECT %s:%d HTTP/1.1\r\nHost: %s\r\n\r\n", host, relayPort, host)
	br := bufio.NewReader(raw)
	// read the 200 Connection Established line + headers
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read connect resp: %v", err)
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}

	tc := tls.Client(raw, &tls.Config{ServerName: host, RootCAs: pool})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("client tls handshake: %v", err)
	}
	fmt.Fprintf(tc, "GET /v1/messages HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host)
	io.ReadAll(tc) // drain until close

	lg.Sync()
	time.Sleep(150 * time.Millisecond)

	// Read the log and find the conn_close verdict.
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	var verdict string
	var sseEvents float64
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		if m["event"] == "conn_close" {
			verdict, _ = m["verdict"].(string)
			if sse, ok := m["sse"].(map[string]any); ok {
				sseEvents, _ = sse["events"].(float64)
			}
		}
	}
	if verdict != "truncated_no_stop" {
		t.Fatalf("expected truncated_no_stop, got %q (sse events=%v)", verdict, sseEvents)
	}
	if sseEvents < 2 {
		t.Fatalf("expected >=2 sse events parsed, got %v", sseEvents)
	}
}

// TestEndToEnd_CapturesRequestBody drives a POST /v1/messages through the same
// decrypt path and asserts the decrypted request body — which carries the system
// prompt on the wire — is both counted (bytesUp) and recorded (reqSample) in the
// log when BodyMode is "full". This is the plaintext upstream capture we added.
func TestEndToEnd_CapturesRequestBody(t *testing.T) {
	dir := t.TempDir()
	orig, _ := os.Getwd()
	os.Chdir(dir)
	defer os.Chdir(orig)

	host := "relay.test.local"
	cp, err := certs.EnsureCerts(host)
	if err != nil {
		t.Fatalf("EnsureCerts: %v", err)
	}
	leaf, err := tls.LoadX509KeyPair(cp.LeafCert, cp.LeafKey)
	if err != nil {
		t.Fatalf("load leaf: %v", err)
	}

	// Fake upstream: read the full request body, then reply with a clean stop so
	// the connection classifies normally and we can focus on the request capture.
	relayLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{leaf}})
	if err != nil {
		t.Fatalf("relay listen: %v", err)
	}
	defer relayLn.Close()
	relayPort := relayLn.Addr().(*net.TCPAddr).Port
	go func() {
		conn, err := relayLn.Accept()
		if err != nil {
			return
		}
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		io.ReadAll(req.Body) // consume the forwarded body
		req.Body.Close()
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n")
		// message_start carries the input/cache token counts; message_delta carries
		// the final output count. Both must surface in the log.
		io.WriteString(conn, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1200,\"cache_read_input_tokens\":3000,\"output_tokens\":1}}}\n\n")
		io.WriteString(conn, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":48}}\n\n")
		io.WriteString(conn, "event: message_stop\ndata: {\"type\":\"message_stop\",\"stop_reason\":\"end_turn\"}\n\n")
		conn.Close()
	}()

	lg, logPath, err := logx.New(filepath.Join(dir, "logs"))
	if err != nil {
		t.Fatalf("logger: %v", err)
	}
	defer lg.Close()

	p := &Proxy{
		Cfg: config.Config{
			Target: host, TargetPrt: relayPort,
			StallMS: 60000, ProbeMS: 600000, BodyMode: "full",
		},
		Log:    lg,
		TLSCfg: &tls.Config{Certificates: []tls.Certificate{leaf}},
	}

	caPEM0, _ := os.ReadFile(cp.CACert)
	upPool := x509.NewCertPool()
	upPool.AppendCertsFromPEM(caPEM0)
	tr := StreamClient.Transport.(*http.Transport)
	origDial := tr.DialContext
	origTLS := tr.TLSClientConfig
	relayAddr := fmt.Sprintf("127.0.0.1:%d", relayPort)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, relayAddr)
	}
	tr.TLSClientConfig = &tls.Config{RootCAs: upPool, ServerName: host}
	defer func() { tr.DialContext = origDial; tr.TLSClientConfig = origTLS }()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	defer proxyLn.Close()
	srv := &http.Server{Handler: p}
	go srv.Serve(proxyLn)
	defer srv.Close()
	proxyPort := proxyLn.Addr().(*net.TCPAddr).Port

	caPEM, _ := os.ReadFile(cp.CACert)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	raw, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer raw.Close()
	fmt.Fprintf(raw, "CONNECT %s:%d HTTP/1.1\r\nHost: %s\r\n\r\n", host, relayPort, host)
	br := bufio.NewReader(raw)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read connect resp: %v", err)
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}

	tc := tls.Client(raw, &tls.Config{ServerName: host, RootCAs: pool})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("client tls handshake: %v", err)
	}
	// A minimal Messages API request whose system field is the marker we look for.
	marker := "you-are-a-test-system-prompt"
	body := fmt.Sprintf(`{"model":"claude","system":"%s","messages":[{"role":"user","content":"hi"}]}`, marker)
	fmt.Fprintf(tc, "POST /v1/messages HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		host, len(body), body)
	io.ReadAll(tc)

	lg.Sync()
	time.Sleep(150 * time.Millisecond)

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	var reqSample string
	var bytesUp float64
	var usageSource string
	var usageStart, usageFinal map[string]any
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		if m["event"] == "conn_close" {
			reqSample, _ = m["reqSample"].(string)
			bytesUp, _ = m["bytesUp"].(float64)
			if sse, ok := m["sse"].(map[string]any); ok {
				usageSource, _ = sse["usageSource"].(string)
				usageStart, _ = sse["usageStart"].(map[string]any)
				usageFinal, _ = sse["usageFinal"].(map[string]any)
			}
		}
	}
	if int(bytesUp) != len(body) {
		t.Fatalf("expected bytesUp=%d, got %v", len(body), bytesUp)
	}
	if !strings.Contains(reqSample, marker) {
		t.Fatalf("expected reqSample to contain the system prompt marker %q, got %q", marker, reqSample)
	}
	// Usage is kept per source: message_start carries the prompt-side counts, each
	// message_delta the running output. They are logged separately, never merged.
	if usageSource != "message_start" {
		t.Fatalf("expected usageSource=message_start, got %q", usageSource)
	}
	if usageStart == nil {
		t.Fatalf("expected sse.usageStart in the log, got none")
	}
	if got, _ := usageStart["inputTokens"].(float64); got != 1200 {
		t.Fatalf("expected usageStart.inputTokens=1200, got %v", got)
	}
	if got, _ := usageStart["cacheReadTokens"].(float64); got != 3000 {
		t.Fatalf("expected usageStart.cacheReadTokens=3000, got %v", got)
	}
	if usageFinal == nil {
		t.Fatalf("expected sse.usageFinal in the log, got none")
	}
	if got, _ := usageFinal["outputTokens"].(float64); got != 48 {
		t.Fatalf("expected usageFinal.outputTokens=48 (running final from message_delta), got %v", got)
	}
}

// A POST /v1/messages/count_tokens returns a plain {"input_tokens":N} JSON body,
// not an SSE stream. It shares the /v1/messages prefix, so this pins the two things
// that would otherwise go wrong: it must NOT be classified as a truncated stream
// (it never sends message_stop), and its N must land in the log as countTokens —
// that N is what Claude Code uses to decide whether to auto-compact.
func TestEndToEnd_CountTokens(t *testing.T) {
	dir := t.TempDir()
	orig, _ := os.Getwd()
	os.Chdir(dir)
	defer os.Chdir(orig)

	host := "relay.test.local"
	cp, err := certs.EnsureCerts(host)
	if err != nil {
		t.Fatalf("EnsureCerts: %v", err)
	}
	leaf, err := tls.LoadX509KeyPair(cp.LeafCert, cp.LeafKey)
	if err != nil {
		t.Fatalf("load leaf: %v", err)
	}

	relayLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{leaf}})
	if err != nil {
		t.Fatalf("relay listen: %v", err)
	}
	defer relayLn.Close()
	relayPort := relayLn.Addr().(*net.TCPAddr).Port
	go func() {
		conn, err := relayLn.Accept()
		if err != nil {
			return
		}
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		io.ReadAll(req.Body)
		req.Body.Close()
		// A plain JSON count_tokens response — no SSE, no message_stop.
		payload := `{"input_tokens":152000}`
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			len(payload), payload)
		conn.Close()
	}()

	lg, logPath, err := logx.New(filepath.Join(dir, "logs"))
	if err != nil {
		t.Fatalf("logger: %v", err)
	}
	defer lg.Close()

	p := &Proxy{
		Cfg: config.Config{
			Target: host, TargetPrt: relayPort,
			StallMS: 60000, ProbeMS: 600000, BodyMode: "full",
		},
		Log:    lg,
		TLSCfg: &tls.Config{Certificates: []tls.Certificate{leaf}},
	}

	caPEM0, _ := os.ReadFile(cp.CACert)
	upPool := x509.NewCertPool()
	upPool.AppendCertsFromPEM(caPEM0)
	tr := StreamClient.Transport.(*http.Transport)
	origDial := tr.DialContext
	origTLS := tr.TLSClientConfig
	relayAddr := fmt.Sprintf("127.0.0.1:%d", relayPort)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, relayAddr)
	}
	tr.TLSClientConfig = &tls.Config{RootCAs: upPool, ServerName: host}
	defer func() { tr.DialContext = origDial; tr.TLSClientConfig = origTLS }()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	defer proxyLn.Close()
	srv := &http.Server{Handler: p}
	go srv.Serve(proxyLn)
	defer srv.Close()
	proxyPort := proxyLn.Addr().(*net.TCPAddr).Port

	caPEM, _ := os.ReadFile(cp.CACert)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	raw, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer raw.Close()
	fmt.Fprintf(raw, "CONNECT %s:%d HTTP/1.1\r\nHost: %s\r\n\r\n", host, relayPort, host)
	br := bufio.NewReader(raw)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read connect resp: %v", err)
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}

	tc := tls.Client(raw, &tls.Config{ServerName: host, RootCAs: pool})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("client tls handshake: %v", err)
	}
	body := `{"model":"claude","messages":[{"role":"user","content":"hi"}]}`
	fmt.Fprintf(tc, "POST /v1/messages/count_tokens HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		host, len(body), body)
	io.ReadAll(tc)

	lg.Sync()
	time.Sleep(150 * time.Millisecond)

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	var verdict string
	var countTokens float64
	var haveCount bool
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		if m["event"] == "conn_close" {
			verdict, _ = m["verdict"].(string)
			countTokens, haveCount = m["countTokens"].(float64)
		}
	}
	if verdict != "count_tokens_ok" {
		t.Fatalf("expected count_tokens_ok (must NOT be judged a truncated stream), got %q", verdict)
	}
	if !haveCount || int(countTokens) != 152000 {
		t.Fatalf("expected countTokens=152000 in the log, got %v (present=%v)", countTokens, haveCount)
	}
}

// TestEndToEnd_NonStreamingMessages drives a POST /v1/messages that the relay
// answers with one plain JSON message ("stream":false) instead of an SSE stream.
// Such a response is complete without ever sending message_stop, so judging it by
// stream shape would report every successful non-streaming call as a truncated
// 断流. Asserts the proxy detects it from the response Content-Type and lands on
// non_stream_ok.
func TestEndToEnd_NonStreamingMessages(t *testing.T) {
	dir := t.TempDir()
	orig, _ := os.Getwd()
	os.Chdir(dir)
	defer os.Chdir(orig)

	host := "relay.test.local"
	cp, err := certs.EnsureCerts(host)
	if err != nil {
		t.Fatalf("EnsureCerts: %v", err)
	}
	leaf, err := tls.LoadX509KeyPair(cp.LeafCert, cp.LeafKey)
	if err != nil {
		t.Fatalf("load leaf: %v", err)
	}

	relayLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{leaf}})
	if err != nil {
		t.Fatalf("relay listen: %v", err)
	}
	defer relayLn.Close()
	relayPort := relayLn.Addr().(*net.TCPAddr).Port
	go func() {
		conn, err := relayLn.Accept()
		if err != nil {
			return
		}
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		io.ReadAll(req.Body)
		req.Body.Close()
		// A complete non-streaming Messages response: application/json, no SSE.
		payload := `{"type":"message","role":"assistant","stop_reason":"end_turn",` +
			`"content":[{"type":"text","text":"hi"}],"usage":{"input_tokens":10,"output_tokens":2}}`
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			len(payload), payload)
		conn.Close()
	}()

	lg, logPath, err := logx.New(filepath.Join(dir, "logs"))
	if err != nil {
		t.Fatalf("logger: %v", err)
	}
	defer lg.Close()

	p := &Proxy{
		Cfg: config.Config{
			Target: host, TargetPrt: relayPort,
			StallMS: 60000, ProbeMS: 600000, BodyMode: "full",
		},
		Log:    lg,
		TLSCfg: &tls.Config{Certificates: []tls.Certificate{leaf}},
	}

	caPEM0, _ := os.ReadFile(cp.CACert)
	upPool := x509.NewCertPool()
	upPool.AppendCertsFromPEM(caPEM0)
	tr := StreamClient.Transport.(*http.Transport)
	origDial := tr.DialContext
	origTLS := tr.TLSClientConfig
	relayAddr := fmt.Sprintf("127.0.0.1:%d", relayPort)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, relayAddr)
	}
	tr.TLSClientConfig = &tls.Config{RootCAs: upPool, ServerName: host}
	defer func() { tr.DialContext = origDial; tr.TLSClientConfig = origTLS }()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	defer proxyLn.Close()
	srv := &http.Server{Handler: p}
	go srv.Serve(proxyLn)
	defer srv.Close()
	proxyPort := proxyLn.Addr().(*net.TCPAddr).Port

	caPEM, _ := os.ReadFile(cp.CACert)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	raw, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer raw.Close()
	fmt.Fprintf(raw, "CONNECT %s:%d HTTP/1.1\r\nHost: %s\r\n\r\n", host, relayPort, host)
	br := bufio.NewReader(raw)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read connect resp: %v", err)
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}

	tc := tls.Client(raw, &tls.Config{ServerName: host, RootCAs: pool})
	if err := tc.Handshake(); err != nil {
		t.Fatalf("client tls handshake: %v", err)
	}
	body := `{"model":"claude-opus-5","stream":false,"messages":[{"role":"user","content":"hi"}]}`
	fmt.Fprintf(tc, "POST /v1/messages HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		host, len(body), body)
	io.ReadAll(tc)

	lg.Sync()
	time.Sleep(150 * time.Millisecond)

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	var verdict string
	var sawSSE bool
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		if m["event"] == "conn_close" {
			verdict, _ = m["verdict"].(string)
			_, sawSSE = m["sse"]
		}
	}
	if verdict != "non_stream_ok" {
		t.Fatalf("expected non_stream_ok, got %q", verdict)
	}
	// No SSE state should have been created for a non-streaming response.
	if sawSSE {
		t.Fatalf("expected no sse object in the log for a non-streaming response")
	}
}
