package server

import (
	"bufio"
	"context"
	"encoding/base64"
	"net"
	"net/smtp"
	"strings"
	"sync"
	"testing"
)

type mockSMTPServer struct {
	addr         string
	ln           net.Listener
	wg           sync.WaitGroup
	advertiseTLS bool
	wantUser     string
	wantPass     string

	mu       sync.Mutex
	sawAuth  bool
	authOK   bool
	received string
}

func startMockSMTPServer(t *testing.T, wantUser, wantPass string, advertiseTLS bool) *mockSMTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock smtp failed: %v", err)
	}
	s := &mockSMTPServer{
		addr:         ln.Addr().String(),
		ln:           ln,
		advertiseTLS: advertiseTLS,
		wantUser:     wantUser,
		wantPass:     wantPass,
	}
	s.wg.Add(1)
	go s.serve()
	t.Cleanup(func() {
		_ = s.ln.Close()
		s.wg.Wait()
	})
	return s
}

func (s *mockSMTPServer) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer c.Close()
			s.handleConn(c)
		}(conn)
	}
}

func (s *mockSMTPServer) handleConn(c net.Conn) {
	rw := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
	writeLine := func(line string) {
		_, _ = rw.WriteString(line + "\r\n")
		_ = rw.Flush()
	}
	writeLine("220 mock.smtp.local ESMTP")
	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(cmd)
		switch {
		case strings.HasPrefix(upper, "EHLO ") || strings.HasPrefix(upper, "HELO "):
			writeLine("250-mock.smtp.local")
			if s.advertiseTLS {
				writeLine("250-STARTTLS")
			}
			writeLine("250 AUTH PLAIN")
		case strings.HasPrefix(upper, "AUTH PLAIN "):
			raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cmd[len("AUTH PLAIN "):]))
			want := "\x00" + s.wantUser + "\x00" + s.wantPass
			s.mu.Lock()
			s.sawAuth = true
			ok := err == nil && string(raw) == want
			s.authOK = ok
			s.mu.Unlock()
			if ok {
				writeLine("235 2.7.0 Authentication successful")
			} else {
				writeLine("535 5.7.8 Authentication credentials invalid")
			}
		case strings.HasPrefix(upper, "MAIL FROM:"):
			writeLine("250 2.1.0 Ok")
		case strings.HasPrefix(upper, "RCPT TO:"):
			writeLine("250 2.1.5 Ok")
		case upper == "DATA":
			writeLine("354 End data with <CR><LF>.<CR><LF>")
			var b strings.Builder
			for {
				dl, err := rw.ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimRight(dl, "\r\n") == "." {
					break
				}
				b.WriteString(dl)
			}
			s.mu.Lock()
			s.received = b.String()
			s.mu.Unlock()
			writeLine("250 2.0.0 Ok: queued")
		case upper == "QUIT":
			writeLine("221 2.0.0 Bye")
			return
		default:
			writeLine("500 unrecognized command")
		}
	}
}

func TestEmailNotifierPlaintextAuthAndSecurityInvariants(t *testing.T) {
	t.Run("security_none_with_auth_on_non_loopback_host_succeeds", func(t *testing.T) {
		srv := startMockSMTPServer(t, "ops-user", "relay-pass", false)
		origDial := notifySMTPDialContextAllowPrivate
		notifySMTPDialContextAllowPrivate = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.addr)
		}
		defer func() { notifySMTPDialContextAllowPrivate = origDial }()

		ch, err := newEmailNotifier(NotifyChannel{
			Type:    notifyChannelTypeEmail,
			Enabled: true,
			Config: map[string]string{
				"host":          "10.0.0.25",
				"port":          "25",
				"security":      "none",
				"username":      "ops-user",
				"from":          "monitor@internal.lan",
				"to":            "admin@internal.lan",
				"allow_private": "true",
			},
			Secrets: map[string]string{"password": "relay-pass"},
		})
		if err != nil {
			t.Fatalf("newEmailNotifier failed: %v", err)
		}
		if err := ch.Send(context.Background(), NotifyMessage{Text: "Node Down\nnode-01 offline"}); err != nil {
			t.Fatalf("expected plaintext auth on non-loopback intranet relay to succeed, got %v", err)
		}
		srv.mu.Lock()
		sawAuth, authOK, body := srv.sawAuth, srv.authOK, srv.received
		srv.mu.Unlock()
		if !sawAuth || !authOK {
			t.Fatalf("expected PLAIN auth succeeded on mock SMTP server, sawAuth=%v authOK=%v", sawAuth, authOK)
		}
		if !strings.Contains(body, "node-01 offline") {
			t.Fatalf("expected email body delivered, got %q", body)
		}
	})

	t.Run("security_none_with_wrong_password_returns_auth_error", func(t *testing.T) {
		srv := startMockSMTPServer(t, "ops-user", "relay-pass", false)
		origDial := notifySMTPDialContextAllowPrivate
		notifySMTPDialContextAllowPrivate = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.addr)
		}
		defer func() { notifySMTPDialContextAllowPrivate = origDial }()

		ch, err := newEmailNotifier(NotifyChannel{
			Type:    notifyChannelTypeEmail,
			Enabled: true,
			Config: map[string]string{
				"host":          "10.0.0.25",
				"port":          "25",
				"security":      "none",
				"username":      "ops-user",
				"from":          "monitor@internal.lan",
				"to":            "admin@internal.lan",
				"allow_private": "true",
			},
			Secrets: map[string]string{"password": "wrong-pass"},
		})
		if err != nil {
			t.Fatalf("newEmailNotifier failed: %v", err)
		}
		err = ch.Send(context.Background(), NotifyMessage{Text: "Alert\nBody"})
		if err == nil || !strings.Contains(err.Error(), "邮件认证失败") || !strings.Contains(err.Error(), "535") {
			t.Fatalf("expected 535 auth error, got %v", err)
		}
	})

	t.Run("security_none_without_username_skips_auth", func(t *testing.T) {
		srv := startMockSMTPServer(t, "ops-user", "relay-pass", false)
		origDial := notifySMTPDialContextAllowPrivate
		notifySMTPDialContextAllowPrivate = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.addr)
		}
		defer func() { notifySMTPDialContextAllowPrivate = origDial }()

		ch, err := newEmailNotifier(NotifyChannel{
			Type:    notifyChannelTypeEmail,
			Enabled: true,
			Config: map[string]string{
				"host":          "10.0.0.25",
				"port":          "25",
				"security":      "none",
				"from":          "monitor@internal.lan",
				"to":            "admin@internal.lan",
				"allow_private": "true",
			},
		})
		if err != nil {
			t.Fatalf("newEmailNotifier failed: %v", err)
		}
		if err := ch.Send(context.Background(), NotifyMessage{Text: "Alert\nNoAuth"}); err != nil {
			t.Fatalf("expected unauthenticated relay to succeed, got %v", err)
		}
		srv.mu.Lock()
		sawAuth := srv.sawAuth
		srv.mu.Unlock()
		if sawAuth {
			t.Fatalf("expected AUTH skipped when username is empty")
		}
	})

	t.Run("security_starttls_and_tls_strictly_enforce_encryption", func(t *testing.T) {
		srv := startMockSMTPServer(t, "ops-user", "relay-pass", false)
		origDial := notifySMTPDialContextAllowPrivate
		notifySMTPDialContextAllowPrivate = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.addr)
		}
		defer func() { notifySMTPDialContextAllowPrivate = origDial }()

		// STARTTLS must fail when server does not support STARTTLS (never downgrading to plaintext auth).
		starttlsCh, err := newEmailNotifier(NotifyChannel{
			Type:    notifyChannelTypeEmail,
			Enabled: true,
			Config: map[string]string{
				"host":          "10.0.0.25",
				"port":          "587",
				"security":      "starttls",
				"username":      "ops-user",
				"from":          "monitor@internal.lan",
				"to":            "admin@internal.lan",
				"allow_private": "true",
			},
			Secrets: map[string]string{"password": "relay-pass"},
		})
		if err != nil {
			t.Fatalf("newEmailNotifier(starttls) failed: %v", err)
		}
		if err := starttlsCh.Send(context.Background(), NotifyMessage{Text: "Alert\nBody"}); err == nil || !strings.Contains(err.Error(), "不支持 STARTTLS") {
			t.Fatalf("expected STARTTLS unsupported error, got %v", err)
		}

		// TLS must fail TLS handshake against plaintext relay.
		tlsCh, err := newEmailNotifier(NotifyChannel{
			Type:    notifyChannelTypeEmail,
			Enabled: true,
			Config: map[string]string{
				"host":          "10.0.0.25",
				"port":          "465",
				"security":      "tls",
				"username":      "ops-user",
				"from":          "monitor@internal.lan",
				"to":            "admin@internal.lan",
				"allow_private": "true",
			},
			Secrets: map[string]string{"password": "relay-pass"},
		})
		if err != nil {
			t.Fatalf("newEmailNotifier(tls) failed: %v", err)
		}
		if err := tlsCh.Send(context.Background(), NotifyMessage{Text: "Alert\nBody"}); err == nil || !strings.Contains(err.Error(), "TLS 握手失败") {
			t.Fatalf("expected TLS handshake error, got %v", err)
		}

		srv.mu.Lock()
		sawAuth := srv.sawAuth
		srv.mu.Unlock()
		if sawAuth {
			t.Fatalf("expected credentials never sent in plaintext when security is starttls/tls")
		}
	})

	t.Run("auth_selector_enforces_tls_and_host_binding", func(t *testing.T) {
		for _, sec := range []string{"starttls", "tls"} {
			if _, _, err := sfEmailAuth(sec, "u", "p", "10.0.0.25").Start(&smtp.ServerInfo{Name: "10.0.0.25", TLS: false}); err == nil || !strings.Contains(err.Error(), "unencrypted connection") {
				t.Fatalf("security=%s must still enforce TLS via smtp.PlainAuth, got %v", sec, err)
			}
		}
		plain := sfEmailAuth("none", "u", "p", "10.0.0.25")
		if _, _, err := plain.Start(&smtp.ServerInfo{Name: "other.host", TLS: false}); err == nil || !strings.Contains(err.Error(), "wrong host name") {
			t.Fatalf("expected wrong host name error for mismatched SMTP host, got %v", err)
		}
		if _, err := plain.Next(nil, true); err == nil || !strings.Contains(err.Error(), "unexpected server challenge") {
			t.Fatalf("expected unexpected server challenge error on more=true, got %v", err)
		}
	})

	t.Run("security_none_preserves_allow_private_ssrf_guard", func(t *testing.T) {
		if _, err := newEmailNotifier(NotifyChannel{
			Type:    notifyChannelTypeEmail,
			Enabled: true,
			Config: map[string]string{
				"host":     "10.0.0.25",
				"port":     "25",
				"security": "none",
				"username": "ops-user",
				"from":     "monitor@example.com",
				"to":       "admin@example.com",
			},
			Secrets: map[string]string{"password": "relay-pass"},
		}); err == nil {
			t.Fatalf("expected private SMTP host rejected when allow_private=false")
		}
	})
}
