package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

var passthroughPolicy = Config{"example.com": {HasBase: true, AllowAll: true, Passthrough: true}}

// startPassthroughProxy serves handle on a loopback listener and returns its
// address. The origin is reached through Redirects, which skips address vetting.
func startPassthroughProxy(t *testing.T, cfg Config, originAddr string) string {
	t.Helper()
	ca, err := newCertAuthority()
	if err != nil {
		t.Fatalf("new cert authority: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(c, cfg, ca, Redirects{"example.com": originAddr}, Credentials{})
		}
	}()
	return ln.Addr().String()
}

func connectThroughProxy(t *testing.T, proxyAddr string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(status, "HTTP/1.1 200") {
		t.Fatalf("CONNECT response = %q, err = %v", status, err)
	}
	if line, _ := br.ReadString('\n'); line != "\r\n" {
		t.Fatalf("unexpected extra header %q", line)
	}
	return conn
}

func TestPassthroughKeepsClientTLS(t *testing.T) {
	var mu sync.Mutex
	var seenProtos []string
	var seenSNI string
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	origin.EnableHTTP2 = true
	origin.StartTLS()
	defer origin.Close()
	origin.TLS.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		seenProtos, seenSNI = h.SupportedProtos, h.ServerName
		mu.Unlock()
		return nil, nil
	}

	proxyAddr := startPassthroughProxy(t, passthroughPolicy, origin.Listener.Addr().String())
	conn := connectThroughProxy(t, proxyAddr)

	pool := x509.NewCertPool()
	pool.AddCert(origin.Certificate())
	client := tls.Client(conn, &tls.Config{
		ServerName: "example.com",
		RootCAs:    pool,
		NextProtos: []string{"h2", "http/1.1"},
	})
	if err := client.Handshake(); err != nil {
		t.Fatalf("handshake through passthrough: %v", err)
	}
	state := client.ConnectionState()
	if state.NegotiatedProtocol != "h2" {
		t.Errorf("ALPN = %q, want h2: the proxy must not downgrade the client", state.NegotiatedProtocol)
	}
	if !state.PeerCertificates[0].Equal(origin.Certificate()) {
		t.Error("client saw a certificate other than the origin's: traffic was intercepted")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seenProtos) != 2 || seenProtos[0] != "h2" || seenSNI != "example.com" {
		t.Errorf("origin saw ALPN %v, SNI %q; want the client's own ClientHello", seenProtos, seenSNI)
	}
}

func TestPassthroughRejectsSNIMismatch(t *testing.T) {
	var hits int
	var mu sync.Mutex
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer origin.Close()
	origin.TLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		hits++
		mu.Unlock()
		return nil, nil
	}

	proxyAddr := startPassthroughProxy(t, passthroughPolicy, origin.Listener.Addr().String())
	conn := connectThroughProxy(t, proxyAddr)

	client := tls.Client(conn, &tls.Config{ServerName: "other.example.org", InsecureSkipVerify: true})
	if err := client.Handshake(); err == nil {
		t.Fatal("handshake with a mismatched SNI succeeded: the allowlist can be used for domain fronting")
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Errorf("origin received %d ClientHello(s) for a mismatched SNI, want 0", hits)
	}
}

func TestLoadConfigPassthrough(t *testing.T) {
	load := func(body string) (Config, error) {
		path := filepath.Join(t.TempDir(), "allow.json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return loadConfig(path)
	}

	cfg, err := load(`{"opencode.ai": "passthrough", "github.com": ["GET"]}`)
	if err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if !isPassthrough("opencode.ai", cfg) || !isPassthrough("api.opencode.ai", cfg) {
		t.Error("opencode.ai and its subdomains should be passthrough")
	}
	if isPassthrough("github.com", cfg) || isPassthrough("example.org", cfg) {
		t.Error("only the listed host should be passthrough")
	}

	for name, body := range map[string]string{
		"catch-all":      `{"*": "passthrough"}`,
		"path":           `{"opencode.ai/v1": "passthrough"}`,
		"with path rule": `{"opencode.ai": "passthrough", "opencode.ai/v1": ["GET"]}`,
		"unknown string": `{"opencode.ai": "tunnel"}`,
	} {
		if _, err := load(body); err == nil {
			t.Errorf("%s: config accepted, want an error", name)
		}
	}
}
