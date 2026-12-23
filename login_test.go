package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoginFlowAndControlFetch(t *testing.T) {
	var (
		metaCalls  atomic.Int32
		tokenCalls atomic.Int32
		seenState  string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/innerApi/v1/spa/authServer/corpMetadata":
			n := metaCalls.Add(1)
			q := r.URL.Query()
			if q.Get("corp_code") != "acme" {
				t.Errorf("corp_code = %q, want acme", q.Get("corp_code"))
			}
			if n == 1 {
				seenState = q.Get("linux_state")
				if seenState == "" {
					t.Errorf("missing linux_state")
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code":    200,
					"success": true,
					"data": map[string]any{
						"authUrl":  "https://idp.example/initial",
						"corpCode": "acme",
						"idenSourceList": []map[string]any{
							{"source_id": "idsr_1", "auth_type": "27", "auth_name": "acme"},
						},
					},
				})
				return
			}
			if q.Get("source_id") != "idsr_1" {
				t.Errorf("second corpMetadata source_id = %q, want idsr_1", q.Get("source_id"))
			}
			if q.Get("linux_state") != seenState {
				t.Errorf("second corpMetadata linux_state mismatch")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":    200,
				"success": true,
				"data": map[string]any{
					"authUrl": "https://idp.example/sso?state=" + seenState,
				},
			})

		case "/innerApi/v1/spa/authServer/linux/token":
			if r.URL.Query().Get("linux_state") != seenState {
				t.Errorf("linux/token linux_state = %q, want %q", r.URL.Query().Get("linux_state"), seenState)
			}
			if tokenCalls.Add(1) == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code":    -102,
					"success": true,
					"message": "invalid param",
					"detail":  "pending",
					"data":    nil,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":    200,
				"success": true,
				"data":    "jwt-test-token",
			})

		case "/api/agent/v1/attributes":
			if r.Method != http.MethodPost {
				t.Errorf("attributes method = %s, want POST", r.Method)
			}
			if got := r.Header.Get("Authorization"); got != "Bearer jwt-test-token" {
				t.Errorf("Authorization = %q", got)
			}
			if !strings.Contains(r.Header.Get("Cookie"), "__Host-brizoo-token=jwt-test-token") {
				t.Errorf("Cookie = %q", r.Header.Get("Cookie"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":    0,
				"message": "Success",
				"data":    map[string]any{"user_id": "emp_1", "dev_id": "dev-123"},
			})

		case "/api/agent/v1/configs/ia":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{
					"l1_proxy_servers": []map[string]string{
						{"host": "https://ia1.example:2115"},
						{"host": "https://ia2.example:2115"},
					},
				},
			})

		case "/api/agent/v1/configs/ia_ga_config":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{
					"ga_clusters": []map[string]any{
						{
							"priority": 50,
							"pops": []map[string]string{
								{"server": "https://ia2.example:2115", "sni": "ztna.example", "region": "asia-sg"},
							},
						},
					},
				},
			})

		case "/api/agent/v1/configs/pa_v3":
			if r.Method != http.MethodPost {
				t.Errorf("pa_v3 method = %s, want POST", r.Method)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{
					"default_config": map[string]any{
						"pop_clusters": []map[string]any{
							{
								"name":     "LOW",
								"priority": 10,
								"servers": []map[string]string{
									{"host": "https://pa-low.example:2117", "sni": "ztna.example", "region": "us"},
								},
							},
							{
								"name":     "HIGH",
								"priority": 60,
								"servers": []map[string]string{
									{"host": "https://pa-high.example:2117", "sni": "ztna.example", "region": "sg"},
								},
							},
						},
					},
				},
			})

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var stdout bytes.Buffer
	auth, err := runLoginFlow(context.Background(), loginOptions{
		ControlServer: srv.URL,
		CorpCode:      "acme",
		DeviceID:      "dev-123",
		Timeout:       5 * time.Second,
		NoBrowser:     true,
		Out:           &stdout,
	})
	if err != nil {
		t.Fatalf("runLoginFlow: %v", err)
	}
	if !strings.Contains(stdout.String(), "https://idp.example/sso?state=") {
		t.Fatalf("stdout missing auth URL: %s", stdout.String())
	}
	if auth.Token != "jwt-test-token" || auth.DeviceID != "dev-123" || auth.SourceID != "idsr_1" {
		t.Fatalf("unexpected auth: %+v", auth)
	}

	path := filepath.Join(t.TempDir(), defaultAuthFile)
	if err := saveAuth(path, auth); err != nil {
		t.Fatalf("saveAuth: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("auth file perm = %o, want 600", perm)
	}
	loaded, err := loadAuth(path)
	if err != nil {
		t.Fatalf("loadAuth: %v", err)
	}
	cc, err := loaded.controlClient()
	if err != nil {
		t.Fatalf("controlClient: %v", err)
	}

	attr, err := cc.fetchUserAttr(context.Background())
	if err != nil || !strings.Contains(string(attr), `"user_id":"emp_1"`) {
		t.Fatalf("fetchUserAttr = %s, err=%v", string(attr), err)
	}
	iaPOPs, err := cc.fetchIAAndGAPOPs(context.Background())
	if err != nil {
		t.Fatalf("fetchIAAndGAPOPs: %v", err)
	}
	if len(iaPOPs) != 2 || iaPOPs[0].Server != "https://ia1.example:2115" ||
		iaPOPs[1].Region != "asia-sg" || iaPOPs[1].SNI != "ztna.example" || iaPOPs[1].Priority != 50 {
		t.Fatalf("unexpected IA/GA POPs: %+v", iaPOPs)
	}
	paPOPs, err := cc.fetchPAPOPs(context.Background())
	if err != nil {
		t.Fatalf("fetchPAPOPs: %v", err)
	}
	if len(paPOPs) != 2 || paPOPs[0].Server != "https://pa-high.example:2117" || paPOPs[0].SNI != "ztna.example" {
		t.Fatalf("unexpected PA POPs (priority sort): %+v", paPOPs)
	}

	pop, err := selectPOP(paPOPs, "pa", "")
	if err != nil || pop.Server != "https://pa-high.example:2117" || pop.SNI != "ztna.example" {
		t.Fatalf("selectPOP pa = %+v, err=%v", pop, err)
	}
	popByHost, err := selectPOP(paPOPs, "pa", "pa-high.example:2117")
	if err != nil || popByHost.SNI != "ztna.example" {
		t.Fatalf("selectPOP override by host = %+v, err=%v", popByHost, err)
	}
	customPop, err := selectPOP(iaPOPs, "ia", "https://custom.example:2115")
	if err != nil || customPop.Server != "https://custom.example:2115" {
		t.Fatalf("selectPOP custom = %+v, err=%v", customPop, err)
	}
	barePop, err := selectPOP(paPOPs, "pa", "198.51.100.10:2117")
	if err != nil || barePop.Server != "https://198.51.100.10:2117" {
		t.Fatalf("selectPOP bare host:port = %+v, err=%v", barePop, err)
	}
}

func TestLoginMultipleSourcesRequiresFlag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code":    200,
			"success": true,
			"data": map[string]any{
				"idenSourceList": []map[string]any{
					{"source_id": "src_a", "auth_name": "Google"},
					{"source_id": "src_b", "auth_name": "Okta"},
				},
			},
		})
	}))
	defer srv.Close()

	_, err := runLoginFlow(context.Background(), loginOptions{
		ControlServer: srv.URL,
		CorpCode:      "acme",
		NoBrowser:     true,
	})
	if err == nil || !strings.Contains(err.Error(), "--source-id") || !strings.Contains(err.Error(), "src_a") {
		t.Fatalf("expected --source-id guidance error, got %v", err)
	}
}

func TestRacePOPs(t *testing.T) {
	// A TCP listener that immediately drops connections simulates a node whose
	// TCP port is open but TLS is broken.
	brokenLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer brokenLn.Close()
	go func() {
		for {
			c, err := brokenLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// Borrow a self-signed test certificate from httptest.NewTLSServer.
	certSrv := httptest.NewTLSServer(nil)
	certSrv.Close()

	liveLn, err := tls.Listen("tcp", "127.0.0.1:0", certSrv.TLS)
	if err != nil {
		t.Fatal(err)
	}
	defer liveLn.Close()
	liveAddr := liveLn.Addr().String()

	seenSNI := make(chan string, 4)
	go func() {
		for {
			c, err := liveLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err == nil {
					seenSNI <- tc.ConnectionState().ServerName
				}
				var buf [1]byte
				_, _ = tc.Read(buf[:])
			}(c)
		}
	}()

	pops := []POP{
		{Server: "https://" + brokenLn.Addr().String(), Region: "broken-tls"},
		{Server: "https://" + liveAddr, Region: "live", SNI: "ztna.example"},
	}
	winPOP, winConn, err := racePOPs(context.Background(), pops)
	if err != nil {
		t.Fatalf("racePOPs: %v", err)
	}
	defer winConn.Close()
	if winPOP.Region != "live" || winPOP.SNI != "ztna.example" {
		t.Fatalf("unexpected winning POP: %+v", winPOP)
	}
	if sni := <-seenSNI; sni != "ztna.example" {
		t.Fatalf("TLS SNI = %q, want ztna.example", sni)
	}

	if _, _, err := racePOPs(context.Background(), []POP{{Server: "https://" + brokenLn.Addr().String()}}); err == nil {
		t.Fatal("expected error when all POPs fail TLS")
	}
}

func TestParseListenSpecs(t *testing.T) {
	specs, err := parseListenSpecs([]string{
		"1080=ga",
		"0.0.0.0:1081=ga@198.51.100.10:2115",
		":1082=ga@https://198.51.100.10:2115",
		"18080=pa/app.internal:443",
		"[::1]:18081=pa@https://203.0.113.20:2117/db.internal:5432",
	})
	if err != nil {
		t.Fatalf("parseListenSpecs: %v", err)
	}
	want := []listenSpec{
		{Listen: "127.0.0.1:1080", Line: "ga"},
		{Listen: "0.0.0.0:1081", Line: "ga", Server: "https://198.51.100.10:2115"},
		{Listen: ":1082", Line: "ga", Server: "https://198.51.100.10:2115"},
		{Listen: "127.0.0.1:18080", Line: "pa", Remote: "app.internal:443"},
		{Listen: "[::1]:18081", Line: "pa", Server: "https://203.0.113.20:2117", Remote: "db.internal:5432"},
	}
	for i, w := range want {
		if specs[i] != w {
			t.Errorf("spec[%d] = %+v, want %+v", i, specs[i], w)
		}
	}

	invalid := [][]string{
		{"ga"},
		{"=ga"},
		{"99999=ga"},
		{"1080=unknown"},
		{"1080=ga@"},
		{"1080=pa/"},
		{"1080=pa/no-port"},
		{"1080=ga", "127.0.0.1:1080=pa"},
	}
	for _, tc := range invalid {
		if _, err := parseListenSpecs(tc); err == nil {
			t.Errorf("parseListenSpecs(%v) succeeded, want error", tc)
		}
	}
}

func TestIsAuthError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{name: "http 401", err: &httpError{path: "/api", status: http.StatusUnauthorized, body: "expired"}, want: true},
		{name: "api 401", err: &apiError{path: "/api", code: http.StatusUnauthorized, message: "unauthorized"}, want: true},
		{name: "joined same-type http 503 then 401", err: errors.Join(&httpError{path: "/a", status: http.StatusServiceUnavailable}, &httpError{path: "/b", status: http.StatusUnauthorized}), want: true},
		{name: "joined same-type api 500 then 401", err: errors.Join(&apiError{path: "/a", code: 500}, &apiError{path: "/b", code: http.StatusUnauthorized}), want: true},
		{name: "http 503", err: &httpError{path: "/api", status: http.StatusServiceUnavailable}, want: false},
		{name: "api -102", err: &apiError{path: "/api", code: -102}, want: false},
		{name: "generic", err: errors.New("boom"), want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isAuthError(tc.err); got != tc.want {
				t.Fatalf("isAuthError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestLoginReuseSession(t *testing.T) {
	type serverCfg struct {
		validToken string
		newToken   string
		attrMode   string // "", "api401", "http503"
		hangToken  bool
	}
	newServer := func(t *testing.T, cfg serverCfg) (*httptest.Server, *atomic.Int32, *atomic.Int32) {
		t.Helper()
		var attrCalls, ssoCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/agent/v1/attributes":
				attrCalls.Add(1)
				switch cfg.attrMode {
				case "http503":
					http.Error(w, "service unavailable", http.StatusServiceUnavailable)
					return
				case "api401":
					_, _ = io.WriteString(w, `{"code":401,"message":"expired"}`)
					return
				}
				if r.Header.Get("Authorization") != "Bearer "+cfg.validToken {
					http.Error(w, "token expired", http.StatusUnauthorized)
					return
				}
				_, _ = io.WriteString(w, `{"code":0,"data":{"user_id":"u1"}}`)
			case "/innerApi/v1/spa/authServer/corpMetadata":
				ssoCalls.Add(1)
				_, _ = io.WriteString(w, `{"code":200,"data":{"authUrl":"https://idp.example/sso"}}`)
			case "/innerApi/v1/spa/authServer/linux/token":
				if cfg.hangToken {
					_, _ = io.WriteString(w, `{"code":-102,"detail":"pending"}`)
					return
				}
				_, _ = io.WriteString(w, `{"code":200,"data":"`+cfg.newToken+`"}`)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		return srv, &attrCalls, &ssoCalls
	}

	t.Run("reuses valid session without SSO", func(t *testing.T) {
		srv, attrCalls, ssoCalls := newServer(t, serverCfg{validToken: "live-jwt", newToken: "unused"})
		authPath := filepath.Join(t.TempDir(), defaultAuthFile)
		seed := &Auth{ControlServer: srv.URL, CorpCode: "acme", DeviceID: "dev-1", SourceID: "src-1", Token: "live-jwt"}
		if err := saveAuth(authPath, seed); err != nil {
			t.Fatal(err)
		}
		for _, serverFlag := range []string{"", srv.URL + "/"} {
			var out bytes.Buffer
			err := runLogin(context.Background(), authPath, loginOptions{ControlServer: serverFlag, Timeout: 5 * time.Second, NoBrowser: true, Out: &out}, false)
			if err != nil {
				t.Fatalf("runLogin(server=%q): %v", serverFlag, err)
			}
			if !strings.Contains(out.String(), "Reusing valid auth") {
				t.Fatalf("unexpected output: %q", out.String())
			}
		}
		if attrCalls.Load() != 2 || ssoCalls.Load() != 0 {
			t.Fatalf("attrCalls=%d ssoCalls=%d, want 2 and 0", attrCalls.Load(), ssoCalls.Load())
		}
	})

	t.Run("HTTP 401 clears stale token and re-authenticates reusing metadata", func(t *testing.T) {
		srv, attrCalls, ssoCalls := newServer(t, serverCfg{validToken: "live-jwt", newToken: "fresh-jwt"})
		authPath := filepath.Join(t.TempDir(), defaultAuthFile)
		if err := saveAuth(authPath, &Auth{ControlServer: srv.URL, CorpCode: "acme", DeviceID: "dev-keep", SourceID: "src-keep", Token: "expired-jwt"}); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := runLogin(context.Background(), authPath, loginOptions{Timeout: 5 * time.Second, NoBrowser: true, Out: &out}, false); err != nil {
			t.Fatalf("runLogin: %v", err)
		}
		if attrCalls.Load() != 1 || ssoCalls.Load() != 1 {
			t.Fatalf("attrCalls=%d ssoCalls=%d, want 1 and 1", attrCalls.Load(), ssoCalls.Load())
		}
		saved, err := loadAuth(authPath)
		if err != nil || saved.Token != "fresh-jwt" || saved.CorpCode != "acme" || saved.DeviceID != "dev-keep" || saved.SourceID != "src-keep" {
			t.Fatalf("saved auth = %+v, err=%v", saved, err)
		}
	})

	t.Run("API 401 clears token on disk even if SSO is canceled", func(t *testing.T) {
		srv, _, ssoCalls := newServer(t, serverCfg{attrMode: "api401", hangToken: true})
		authPath := filepath.Join(t.TempDir(), defaultAuthFile)
		if err := saveAuth(authPath, &Auth{ControlServer: srv.URL, CorpCode: "acme", DeviceID: "dev-keep", SourceID: "src-keep", Token: "expired-jwt"}); err != nil {
			t.Fatal(err)
		}
		if err := runLogin(context.Background(), authPath, loginOptions{Timeout: 50 * time.Millisecond, NoBrowser: true, Out: io.Discard}, false); err == nil {
			t.Fatal("expected timeout error from SSO")
		}
		if ssoCalls.Load() != 1 {
			t.Fatalf("ssoCalls = %d, want 1", ssoCalls.Load())
		}
		saved, err := loadAuth(authPath)
		if err != nil || saved.Token != "" || saved.ControlServer != srv.URL || saved.CorpCode != "acme" || saved.DeviceID != "dev-keep" || saved.SourceID != "src-keep" {
			t.Fatalf("expected cleared token with preserved metadata, got %+v err=%v", saved, err)
		}
	})

	t.Run("missing auth file or empty token enters login flow directly", func(t *testing.T) {
		srv, attrCalls, ssoCalls := newServer(t, serverCfg{newToken: "new-jwt"})
		missingPath := filepath.Join(t.TempDir(), defaultAuthFile)
		if err := runLogin(context.Background(), missingPath, loginOptions{ControlServer: srv.URL, CorpCode: "acme", Timeout: 5 * time.Second, NoBrowser: true, Out: io.Discard}, false); err != nil {
			t.Fatalf("missing auth runLogin: %v", err)
		}
		emptyPath := filepath.Join(t.TempDir(), defaultAuthFile)
		if err := saveAuth(emptyPath, &Auth{ControlServer: srv.URL, CorpCode: "acme", DeviceID: "dev-2"}); err != nil {
			t.Fatal(err)
		}
		if err := runLogin(context.Background(), emptyPath, loginOptions{Timeout: 5 * time.Second, NoBrowser: true, Out: io.Discard}, false); err != nil {
			t.Fatalf("empty token runLogin: %v", err)
		}
		if attrCalls.Load() != 0 || ssoCalls.Load() != 2 {
			t.Fatalf("attrCalls=%d ssoCalls=%d, want 0 and 2", attrCalls.Load(), ssoCalls.Load())
		}
	})

	t.Run("non-401 error fails without clearing token or launching SSO", func(t *testing.T) {
		srv, attrCalls, ssoCalls := newServer(t, serverCfg{attrMode: "http503"})
		authPath := filepath.Join(t.TempDir(), defaultAuthFile)
		if err := saveAuth(authPath, &Auth{ControlServer: srv.URL, CorpCode: "acme", DeviceID: "dev-1", Token: "keep-jwt"}); err != nil {
			t.Fatal(err)
		}
		err := runLogin(context.Background(), authPath, loginOptions{Timeout: 5 * time.Second, NoBrowser: true, Out: io.Discard}, false)
		if err == nil || !strings.Contains(err.Error(), "HTTP 503") {
			t.Fatalf("expected HTTP 503 error, got %v", err)
		}
		if attrCalls.Load() != 1 || ssoCalls.Load() != 0 {
			t.Fatalf("attrCalls=%d ssoCalls=%d, want 1 and 0", attrCalls.Load(), ssoCalls.Load())
		}
		saved, err := loadAuth(authPath)
		if err != nil || saved.Token != "keep-jwt" {
			t.Fatalf("expected token preserved on 503, got %+v err=%v", saved, err)
		}
	})

	t.Run("force or target flag override skips reuse", func(t *testing.T) {
		srv, attrCalls, ssoCalls := newServer(t, serverCfg{validToken: "live-jwt", newToken: "forced-jwt"})
		authPath := filepath.Join(t.TempDir(), defaultAuthFile)
		if err := saveAuth(authPath, &Auth{ControlServer: srv.URL, CorpCode: "acme", DeviceID: "dev-1", Token: "live-jwt"}); err != nil {
			t.Fatal(err)
		}
		if err := runLogin(context.Background(), authPath, loginOptions{Timeout: 5 * time.Second, NoBrowser: true, Out: io.Discard}, true); err != nil {
			t.Fatalf("force runLogin: %v", err)
		}
		if err := runLogin(context.Background(), authPath, loginOptions{CorpCode: "other", Timeout: 5 * time.Second, NoBrowser: true, Out: io.Discard}, false); err != nil {
			t.Fatalf("override corp runLogin: %v", err)
		}
		if attrCalls.Load() != 0 || ssoCalls.Load() != 2 {
			t.Fatalf("attrCalls=%d ssoCalls=%d, want 0 and 2", attrCalls.Load(), ssoCalls.Load())
		}
		saved, err := loadAuth(authPath)
		if err != nil || saved.Token != "forced-jwt" || saved.CorpCode != "other" {
			t.Fatalf("saved auth = %+v, err=%v", saved, err)
		}
	})
}
