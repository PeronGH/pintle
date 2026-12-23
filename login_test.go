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
		{name: "joined 401", err: errors.Join(errors.New("other"), &httpError{path: "/api", status: http.StatusUnauthorized}), want: true},
		{name: "joined same-type http 503 then 401", err: errors.Join(&httpError{path: "/ia", status: http.StatusServiceUnavailable}, &httpError{path: "/ia_ga", status: http.StatusUnauthorized}), want: true},
		{name: "joined same-type api 500 then 401", err: errors.Join(&apiError{path: "/ia", code: 500}, &apiError{path: "/ia_ga", code: http.StatusUnauthorized}), want: true},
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

func TestLoginFlowInteractivePrompts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/innerApi/v1/spa/authServer/corpMetadata":
			if sid := r.URL.Query().Get("source_id"); sid == "" {
				_, _ = io.WriteString(w, `{"code":200,"data":{"idenSourceList":[{"source_id":"src_a","auth_name":"Google"},{"source_id":"src_b","auth_name":"Okta"}]}}`)
				return
			} else {
				_, _ = io.WriteString(w, `{"code":200,"data":{"authUrl":"https://idp.example/sso?source=`+sid+`"}}`)
			}
		case "/innerApi/v1/spa/authServer/linux/token":
			_, _ = io.WriteString(w, `{"code":200,"data":"prompt-jwt"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Run("prompts for server, corp, and identity source index", func(t *testing.T) {
		var out bytes.Buffer
		auth, err := runLoginFlow(context.Background(), loginOptions{
			NoBrowser: true,
			Out:       &out,
			Prompt:    newLinePrompter(strings.NewReader(srv.URL+"\nacme\n2\n"), &out),
		})
		if err != nil {
			t.Fatalf("runLoginFlow: %v", err)
		}
		if auth.ControlServer != srv.URL || auth.CorpCode != "acme" || auth.SourceID != "src_b" || auth.Token != "prompt-jwt" {
			t.Fatalf("unexpected auth: %+v", auth)
		}
		if !strings.Contains(out.String(), "2) src_b (Okta)") {
			t.Fatalf("missing numbered source list in output: %s", out.String())
		}
	})

	t.Run("accepts direct source_id and rejects invalid selection", func(t *testing.T) {
		var out bytes.Buffer
		auth, err := runLoginFlow(context.Background(), loginOptions{
			ControlServer: srv.URL,
			CorpCode:      "acme",
			NoBrowser:     true,
			Out:           &out,
			Prompt:        newLinePrompter(strings.NewReader("src_a\n"), &out),
		})
		if err != nil || auth.SourceID != "src_a" {
			t.Fatalf("got auth=%+v err=%v", auth, err)
		}

		if _, err := runLoginFlow(context.Background(), loginOptions{
			ControlServer: srv.URL,
			CorpCode:      "acme",
			NoBrowser:     true,
			Out:           &out,
			Prompt:        newLinePrompter(strings.NewReader("99\n"), &out),
		}); err == nil || !strings.Contains(err.Error(), "invalid identity source selection") {
			t.Fatalf("expected invalid selection error, got %v", err)
		}
	})

	t.Run("line prompter respects context cancellation", func(t *testing.T) {
		pr, pw := io.Pipe()
		defer pr.Close()
		defer pw.Close()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var out bytes.Buffer
		if _, err := newLinePrompter(pr, &out)(ctx, "Server: "); !errors.Is(err, context.Canceled) {
			t.Fatalf("got err=%v, want context.Canceled", err)
		}
		if out.Len() != 0 {
			t.Fatalf("expected no prompt output on canceled ctx, got %q", out.String())
		}
		if _, err := newLinePrompter(strings.NewReader("already-ready\n"), &out)(ctx, "Server: "); !errors.Is(err, context.Canceled) {
			t.Fatalf("buffered canceled prompt got err=%v, want context.Canceled", err)
		}
	})
}

func startAutoLoginControlServer(t *testing.T, validToken string, popURL string, fail503 bool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var loginCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/innerApi/v1/spa/authServer/corpMetadata":
			loginCalls.Add(1)
			_, _ = io.WriteString(w, `{"code":200,"data":{"authUrl":"https://idp.example/sso"}}`)
		case "/innerApi/v1/spa/authServer/linux/token":
			_, _ = io.WriteString(w, `{"code":200,"data":"`+validToken+`"}`)
		case "/api/agent/v1/attributes", "/api/agent/v1/configs/ia", "/api/agent/v1/configs/ia_ga_config":
			if fail503 && r.URL.Path == "/api/agent/v1/attributes" {
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
				return
			}
			if r.Header.Get("Authorization") != "Bearer "+validToken {
				http.Error(w, "token expired", http.StatusUnauthorized)
				return
			}
			switch r.URL.Path {
			case "/api/agent/v1/attributes":
				_, _ = io.WriteString(w, `{"code":0,"data":{"user_id":"u1"}}`)
			case "/api/agent/v1/configs/ia":
				_, _ = io.WriteString(w, `{"code":0,"data":{"l1_proxy_servers":[{"host":"`+popURL+`"}]}}`)
			default:
				_, _ = io.WriteString(w, `{"code":0,"data":{}}`)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &loginCalls
}

func freeTestAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitForListener(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("listener %s did not come up in time", addr)
}

func TestListenAutoLogin(t *testing.T) {
	dummyPOP := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not a chisel server", http.StatusBadRequest)
	}))
	defer dummyPOP.Close()

	cases := []struct {
		name      string
		token     string
		initial   *Auth
		useFlags  bool
		promptIn  func(serverURL string) string
		wantDevID string
		wantSrcID string
	}{
		{name: "missing auth via flags", token: "fresh-jwt-1", useFlags: true},
		{name: "missing auth via interactive prompt", token: "fresh-jwt-prompt", promptIn: func(u string) string { return u + "\nacme\n" }},
		{name: "empty token reuses saved metadata", token: "fresh-jwt-2", initial: &Auth{CorpCode: "acme", DeviceID: "dev-keep", SourceID: "src-keep"}, wantDevID: "dev-keep", wantSrcID: "src-keep"},
		{name: "expired token (HTTP 401) re-logs in once", token: "fresh-jwt-3", initial: &Auth{CorpCode: "acme", DeviceID: "dev-keep", Token: "expired-jwt"}, wantDevID: "dev-keep"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctrlSrv, loginCalls := startAutoLoginControlServer(t, tc.token, dummyPOP.URL, false)
			authPath := filepath.Join(t.TempDir(), defaultAuthFile)
			if tc.initial != nil {
				seed := *tc.initial
				seed.ControlServer = ctrlSrv.URL
				if err := saveAuth(authPath, &seed); err != nil {
					t.Fatal(err)
				}
			}
			var out bytes.Buffer
			loginOpts := loginOptions{NoBrowser: true, Out: &out}
			if tc.useFlags {
				loginOpts.ControlServer = ctrlSrv.URL
				loginOpts.CorpCode = "acme"
			}
			if tc.promptIn != nil {
				loginOpts.Prompt = newLinePrompter(strings.NewReader(tc.promptIn(ctrlSrv.URL)), &out)
			}
			listenAddr := freeTestAddr(t)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				done <- runListen(ctx, listenOptions{
					AuthPath: authPath,
					Specs:    []listenSpec{{Listen: listenAddr, Line: "ia"}},
					Login:    loginOpts,
				})
			}()
			waitForListener(t, listenAddr)
			cancel()
			if err := <-done; err != nil {
				t.Fatalf("runListen: %v", err)
			}
			if loginCalls.Load() != 1 {
				t.Fatalf("loginCalls = %d, want 1", loginCalls.Load())
			}
			saved, err := loadAuth(authPath)
			if err != nil || saved.Token != tc.token || saved.CorpCode != "acme" {
				t.Fatalf("saved auth = %+v, err=%v", saved, err)
			}
			if tc.wantDevID != "" && saved.DeviceID != tc.wantDevID {
				t.Fatalf("DeviceID = %q, want %q", saved.DeviceID, tc.wantDevID)
			}
			if tc.wantSrcID != "" && saved.SourceID != tc.wantSrcID {
				t.Fatalf("SourceID = %q, want %q", saved.SourceID, tc.wantSrcID)
			}
		})
	}

	t.Run("non-auth HTTP 503 does not trigger login", func(t *testing.T) {
		ctrlSrv, loginCalls := startAutoLoginControlServer(t, "valid-jwt", dummyPOP.URL, true)
		authPath := filepath.Join(t.TempDir(), defaultAuthFile)
		if err := saveAuth(authPath, &Auth{ControlServer: ctrlSrv.URL, CorpCode: "acme", DeviceID: "dev-1", Token: "valid-jwt"}); err != nil {
			t.Fatal(err)
		}
		err := runListen(context.Background(), listenOptions{
			AuthPath: authPath,
			Specs:    []listenSpec{{Listen: freeTestAddr(t), Line: "ia"}},
			Login:    loginOptions{NoBrowser: true, Out: io.Discard},
		})
		if err == nil || !strings.Contains(err.Error(), "HTTP 503") {
			t.Fatalf("expected HTTP 503 error, got %v", err)
		}
		if loginCalls.Load() != 0 {
			t.Fatalf("expected 0 login calls on 503, got %d", loginCalls.Load())
		}
	})
}
