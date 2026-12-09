package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/net/http/httpproxy"
)

type staticCallbackResolver struct {
	addrs map[string][]net.IPAddr
}

func (r staticCallbackResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if ips, ok := r.addrs[strings.ToLower(strings.TrimSpace(host))]; ok {
		return ips, nil
	}
	return nil, errors.New("lookup " + host + ": no such host")
}

func makeEnvProxyFunc(cfg httpproxy.Config) func(*http.Request) (*url.URL, error) {
	fn := cfg.ProxyFunc()
	return func(req *http.Request) (*url.URL, error) {
		return fn(req.URL)
	}
}

func cloneClientWithProxy(t *testing.T, base *http.Client, proxyFn func(*http.Request) (*url.URL, error)) *http.Client {
	t.Helper()
	cloned := *base
	switch tr := base.Transport.(type) {
	case *proxyAwareRestrictedTransport:
		if tr.proxied == nil || tr.proxied.Proxy == nil {
			t.Fatalf("expected proxyAwareRestrictedTransport.proxied.Proxy to be configured")
		}
		if tr.direct == nil || tr.direct.Proxy != nil {
			t.Fatalf("expected proxyAwareRestrictedTransport.direct.Proxy to be nil")
		}
		proxied := tr.proxied.Clone()
		proxied.Proxy = proxyFn
		cloned.Transport = &proxyAwareRestrictedTransport{
			direct:      tr.direct.Clone(),
			proxied:     proxied,
			wrapDialErr: tr.wrapDialErr,
		}
	case *http.Transport:
		if tr.Proxy == nil {
			t.Fatalf("expected http.Transport.Proxy to be configured, got nil")
		}
		c := tr.Clone()
		c.Proxy = proxyFn
		cloned.Transport = c
	default:
		t.Fatalf("unexpected transport type %T", base.Transport)
	}
	return &cloned
}

func TestNotifyClientsProxyRoutingAndSSRFProtection(t *testing.T) {
	// Verify production singleton clients have proxy enabled (and restricted client uses proxyAwareRestrictedTransport).
	t.Run("production_singletons_enable_proxy", func(t *testing.T) {
		rt, ok := sfNotifyClient().Transport.(*proxyAwareRestrictedTransport)
		if !ok {
			t.Fatalf("expected sfNotifyClient().Transport to be *proxyAwareRestrictedTransport, got %T", sfNotifyClient().Transport)
		}
		if rt.proxied == nil || rt.proxied.Proxy == nil {
			t.Fatalf("expected sfNotifyClient() proxied transport to have Proxy configured")
		}
		if rt.direct == nil || rt.direct.Proxy != nil {
			t.Fatalf("expected sfNotifyClient() direct transport to bypass proxy")
		}
		allowTr, ok := sfNotifyClientAllowPrivate().Transport.(*http.Transport)
		if !ok {
			t.Fatalf("expected sfNotifyClientAllowPrivate().Transport to be *http.Transport, got %T", sfNotifyClientAllowPrivate().Transport)
		}
		if allowTr.Proxy == nil {
			t.Fatalf("expected sfNotifyClientAllowPrivate() transport to have Proxy configured, got nil")
		}
	})

	var proxyHits atomic.Int32
	var lastProxiedHost atomic.Value
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		lastProxiedHost.Store(r.URL.Host)
		if strings.HasPrefix(r.URL.Path, "/redir") {
			http.Redirect(w, r, "http://10.0.0.1/secret", http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
	}))
	defer proxySrv.Close()

	var directHits atomic.Int32
	directSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		directHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
	}))
	defer directSrv.Close()

	t.Run("restricted_client_routes_public_target_via_loopback_proxy", func(t *testing.T) {
		proxyHits.Store(0)
		proxyFn := makeEnvProxyFunc(httpproxy.Config{HTTPProxy: proxySrv.URL})
		client := cloneClientWithProxy(t, sfNotifyClient(), proxyFn)
		client.Transport.(*proxyAwareRestrictedTransport).direct.DialContext = func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("unexpected direct dial: proxy was bypassed")
		}
		origSend := notifySendHTTP
		notifySendHTTP = client.Do
		defer func() { notifySendHTTP = origSend }()

		ch, err := sfNewFeishuNotifier(NotifyChannel{
			Type:    notifyChannelTypeFeishu,
			Enabled: true,
			Secrets: map[string]string{"webhook": "http://93.184.216.34/hook"},
		})
		if err != nil {
			t.Fatalf("sfNewFeishuNotifier failed: %v", err)
		}
		if err := ch.Send(context.Background(), NotifyMessage{Text: "Alert\nProxied"}); err != nil {
			t.Fatalf("expected proxied public notify to succeed, got %v", err)
		}
		if proxyHits.Load() != 1 || lastProxiedHost.Load() != "93.184.216.34" {
			t.Fatalf("expected 1 proxy hit for 93.184.216.34, got hits=%d host=%v", proxyHits.Load(), lastProxiedHost.Load())
		}
	})

	t.Run("restricted_client_blocks_private_targets_even_with_proxy", func(t *testing.T) {
		origResolver := defaultCallbackResolver
		defaultCallbackResolver = staticCallbackResolver{
			addrs: map[string][]net.IPAddr{
				"private-dns.example": {{IP: net.ParseIP("10.1.2.3")}},
			},
		}
		defer func() { defaultCallbackResolver = origResolver }()

		proxyFn := makeEnvProxyFunc(httpproxy.Config{HTTPProxy: proxySrv.URL})
		client := cloneClientWithProxy(t, sfNotifyClient(), proxyFn)

		targets := []string{
			"http://10.0.0.1/hook",
			"http://169.254.169.254/latest/meta-data/",
			"http://192.168.1.10/hook",
			"http://localhost:8080/hook",
			"http://127.0.0.1:8080/hook",
			"http://private-dns.example/hook",
		}
		for _, target := range targets {
			proxyHits.Store(0)
			req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, target, strings.NewReader(`{}`))
			if err != nil {
				t.Fatalf("NewRequest(%s) failed: %v", target, err)
			}
			resp, err := client.Do(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if err == nil {
				t.Fatalf("expected private target %s blocked when allowPrivate=false, got nil error", target)
			}
			var privErr *privateTargetError
			if !errors.As(err, &privErr) {
				t.Fatalf("expected *privateTargetError for %s, got %T: %v", target, err, err)
			}
			if proxyHits.Load() != 0 {
				t.Fatalf("expected proxy NOT contacted for private target %s, got %d hits", target, proxyHits.Load())
			}
		}
	})

	t.Run("restricted_client_blocks_private_target_when_no_proxy_matches", func(t *testing.T) {
		proxyHits.Store(0)
		proxyFn := makeEnvProxyFunc(httpproxy.Config{HTTPProxy: proxySrv.URL, NoProxy: "10.0.0.1"})
		client := cloneClientWithProxy(t, sfNotifyClient(), proxyFn)

		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://10.0.0.1/hook", strings.NewReader(`{}`))
		resp, err := client.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		var privErr *privateTargetError
		if !errors.As(err, &privErr) {
			t.Fatalf("expected *privateTargetError on NO_PROXY fallback to direct transport, got %v", err)
		}
		if proxyHits.Load() != 0 {
			t.Fatalf("expected 0 proxy hits, got %d", proxyHits.Load())
		}
	})

	t.Run("restricted_client_refuses_redirects_via_proxy", func(t *testing.T) {
		proxyHits.Store(0)
		proxyFn := makeEnvProxyFunc(httpproxy.Config{HTTPProxy: proxySrv.URL})
		client := cloneClientWithProxy(t, sfNotifyClient(), proxyFn)
		client.Transport.(*proxyAwareRestrictedTransport).direct.DialContext = func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("unexpected direct dial: proxy was bypassed")
		}
		origSend := notifySendHTTP
		notifySendHTTP = client.Do
		defer func() { notifySendHTTP = origSend }()

		ch, err := sfNewFeishuNotifier(NotifyChannel{
			Type:    notifyChannelTypeFeishu,
			Enabled: true,
			Secrets: map[string]string{"webhook": "http://93.184.216.34/redir"},
		})
		if err != nil {
			t.Fatalf("sfNewFeishuNotifier failed: %v", err)
		}
		err = ch.Send(context.Background(), NotifyMessage{Text: "Alert\nRedirect"})
		if err == nil || !strings.Contains(err.Error(), "重定向") {
			t.Fatalf("expected redirect rejected error, got %v", err)
		}
		if proxyHits.Load() != 1 {
			t.Fatalf("expected redirect not followed (1 hit), got %d hits", proxyHits.Load())
		}
	})

	t.Run("allow_private_client_routes_private_target_via_proxy", func(t *testing.T) {
		proxyHits.Store(0)
		proxyFn := makeEnvProxyFunc(httpproxy.Config{HTTPProxy: proxySrv.URL})
		client := cloneClientWithProxy(t, sfNotifyClientAllowPrivate(), proxyFn)
		origSend := notifySendHTTPAllowPrivate
		notifySendHTTPAllowPrivate = client.Do
		defer func() { notifySendHTTPAllowPrivate = origSend }()

		ch, err := sfNewFeishuNotifier(NotifyChannel{
			Type:    notifyChannelTypeFeishu,
			Enabled: true,
			Config:  map[string]string{"allow_private": "true"},
			Secrets: map[string]string{"webhook": "http://10.0.0.99/hook"},
		})
		if err != nil {
			t.Fatalf("sfNewFeishuNotifier(allow_private) failed: %v", err)
		}
		if err := ch.Send(context.Background(), NotifyMessage{Text: "Alert\nPrivateProxied"}); err != nil {
			t.Fatalf("expected allow_private proxied notify to succeed, got %v", err)
		}
		if proxyHits.Load() != 1 || lastProxiedHost.Load() != "10.0.0.99" {
			t.Fatalf("expected 1 proxy hit for 10.0.0.99, got hits=%d host=%v", proxyHits.Load(), lastProxiedHost.Load())
		}
	})

	t.Run("allow_private_client_connects_directly_without_proxy", func(t *testing.T) {
		proxyHits.Store(0)
		directHits.Store(0)
		proxyFn := makeEnvProxyFunc(httpproxy.Config{})
		client := cloneClientWithProxy(t, sfNotifyClientAllowPrivate(), proxyFn)
		origSend := notifySendHTTPAllowPrivate
		notifySendHTTPAllowPrivate = client.Do
		defer func() { notifySendHTTPAllowPrivate = origSend }()

		ch, err := sfNewFeishuNotifier(NotifyChannel{
			Type:    notifyChannelTypeFeishu,
			Enabled: true,
			Config:  map[string]string{"allow_private": "true"},
			Secrets: map[string]string{"webhook": directSrv.URL + "/hook"},
		})
		if err != nil {
			t.Fatalf("sfNewFeishuNotifier(direct) failed: %v", err)
		}
		if err := ch.Send(context.Background(), NotifyMessage{Text: "Alert\nDirect"}); err != nil {
			t.Fatalf("expected direct notify without proxy to succeed, got %v", err)
		}
		if directHits.Load() != 1 || proxyHits.Load() != 0 {
			t.Fatalf("expected direct=1 proxy=0, got direct=%d proxy=%d", directHits.Load(), proxyHits.Load())
		}
	})
}
