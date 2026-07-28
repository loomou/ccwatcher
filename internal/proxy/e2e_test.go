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
		io.WriteString(conn, "event: message_start\ndata: {\"type\":\"message_start\"}\n\n")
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
		}
	}
	if int(bytesUp) != len(body) {
		t.Fatalf("expected bytesUp=%d, got %v", len(body), bytesUp)
	}
	if !strings.Contains(reqSample, marker) {
		t.Fatalf("expected reqSample to contain the system prompt marker %q, got %q", marker, reqSample)
	}
}
