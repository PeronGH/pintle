package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/jpillora/chisel/share/cnet"
	"github.com/jpillora/chisel/share/settings"
	"golang.org/x/crypto/ssh"
)

type fakePOP struct {
	name            string
	srv             *httptest.Server
	mu              sync.Mutex
	conns           []ssh.Conn
	connCount       atomic.Int32
	rejectUserAttr  atomic.Bool
	rejectRemaining atomic.Int32
	rejectedCount   atomic.Int32
}

func startFakeYunshuPOP(t *testing.T, name string, rejectUserAttr bool) *fakePOP {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sshCfg := &ssh.ServerConfig{
		ServerVersion: "SSH-connector-server",
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}
	sshCfg.AddHostKey(signer)
	upgrader := websocket.Upgrader{
		Subprotocols: []string{"sec_tunnel"},
		CheckOrigin:  func(*http.Request) bool { return true },
	}

	fp := &fakePOP{name: name}
	fp.rejectUserAttr.Store(rejectUserAttr)
	fp.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		sshConn, chans, reqs, err := ssh.NewServerConn(cnet.NewWebSocketConn(ws), sshCfg)
		if err != nil {
			return
		}
		defer sshConn.Close()

		fp.connCount.Add(1)
		fp.mu.Lock()
		fp.conns = append(fp.conns, sshConn)
		fp.mu.Unlock()

		userAttrReady := make(chan struct{})
		var readyOnce sync.Once
		go func() {
			for req := range reqs {
				switch req.Type {
				case "config":
					if _, err := settings.DecodeConfig(req.Payload); err != nil {
						_ = req.Reply(false, []byte(err.Error()))
						continue
					}
					_ = req.Reply(true, nil)
				case "user_attr":
					reject := fp.rejectUserAttr.Load()
					if !reject {
						for n := fp.rejectRemaining.Load(); n > 0; n = fp.rejectRemaining.Load() {
							if fp.rejectRemaining.CompareAndSwap(n, n-1) {
								reject = true
								break
							}
						}
					}
					if reject {
						fp.rejectedCount.Add(1)
						_ = req.Reply(false, []byte("denied"))
						continue
					}
					_ = req.Reply(true, []byte("receive ok"))
					readyOnce.Do(func() { close(userAttrReady) })
				case "extra_info":
					if req.WantReply {
						_ = req.Reply(true, nil)
					}
				case "ping":
					_ = req.Reply(true, []byte("pong"))
				}
			}
		}()

		for newCh := range chans {
			select {
			case <-userAttrReady:
			case <-time.After(2 * time.Second):
				_ = newCh.Reject(ssh.Prohibited, "missing user_attr")
				continue
			}
			extra := string(newCh.ExtraData())
			ch, chReqs, err := newCh.Accept()
			if err != nil {
				continue
			}
			go ssh.DiscardRequests(chReqs)
			go func(ch ssh.Channel, extra string) {
				defer ch.Close()
				body, _ := io.ReadAll(ch)
				_, _ = fmt.Fprintf(ch, "%s|%s|%s", name, extra, string(body))
				_ = ch.CloseWrite()
			}(ch, extra)
		}
	}))
	t.Cleanup(func() {
		fp.dropAll()
		fp.srv.Close()
	})
	return fp
}

func (fp *fakePOP) dropAll() {
	fp.mu.Lock()
	conns := fp.conns
	fp.conns = nil
	fp.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func freeLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func httpConnectRoundTrip(proxyAddr, target, payload string) (string, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		return "", err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("CONNECT status %d", resp.StatusCode)
	}
	if _, err := io.WriteString(c, payload); err != nil {
		return "", err
	}
	_ = c.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(br)
	if err != nil {
		return "", err
	}
	return string(got), nil
}

func tcpForwardRoundTrip(listenAddr, payload string) (string, error) {
	c, err := net.DialTimeout("tcp", listenAddr, 2*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, payload); err != nil {
		return "", err
	}
	_ = c.(*net.TCPConn).CloseWrite()
	got, err := io.ReadAll(c)
	if err != nil {
		return "", err
	}
	return string(got), nil
}

func waitForProxyResponse(t *testing.T, proxyAddr, target, payload, wantSubstr string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var lastErr error
	var lastGot string
	for time.Now().Before(deadline) {
		got, err := httpConnectRoundTrip(proxyAddr, target, payload)
		if err == nil && strings.Contains(got, wantSubstr) {
			return got
		}
		lastGot, lastErr = got, err
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("proxy %s -> %s did not return %q (last got=%q err=%v)", proxyAddr, target, wantSubstr, lastGot, lastErr)
	return ""
}

func waitForTCPForwardResponse(t *testing.T, listenAddr, payload, wantSubstr string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var lastErr error
	var lastGot string
	for time.Now().Before(deadline) {
		got, err := tcpForwardRoundTrip(listenAddr, payload)
		if err == nil && strings.Contains(got, wantSubstr) {
			return got
		}
		lastGot, lastErr = got, err
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("tcp forward %s did not return %q (last got=%q err=%v)", listenAddr, wantSubstr, lastGot, lastErr)
	return ""
}

func waitForConnRefused(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err != nil {
			if errors.Is(err, syscall.ECONNREFUSED) {
				return
			}
		} else {
			_ = c.Close()
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected listener %s to close and refuse connections", addr)
}

func TestListenFlagValidation(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "non-positive refresh interval",
			args: []string{"listen", "--refresh-interval", "0s", "1080=ia"},
			want: "--refresh-interval must be positive",
		},
		{
			name: "negative max retries",
			args: []string{"listen", "--max-retries", "-1", "1080=ia"},
			want: "--max-retries must be non-negative",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newRootCmd()
			cmd.SetArgs(tc.args)
			err := cmd.Execute()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("args %v: got err=%v, want substring %q", tc.args, err, tc.want)
			}
		})
	}
}

func TestConfigStoreRefreshPreservesOnError(t *testing.T) {
	var (
		mu      sync.Mutex
		iaHost  = "https://ia1.example:2115"
		paHost  = "https://pa1.example:2117"
		failAll bool
		failIA  bool
		emptyPA bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		curIA, curPA, fail, fIA, ePA := iaHost, paHost, failAll, failIA, emptyPA
		mu.Unlock()

		if fail {
			http.Error(w, "control plane down", http.StatusServiceUnavailable)
			return
		}
		switch r.URL.Path {
		case "/api/agent/v1/attributes":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"u": "1"}})
		case "/api/agent/v1/configs/ia":
			if fIA {
				http.Error(w, "ia down", http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{"l1_proxy_servers": []map[string]string{{"host": curIA}}},
			})
		case "/api/agent/v1/configs/ia_ga_config":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{}})
		case "/api/agent/v1/configs/pa_v3":
			if ePA {
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{
					"default_config": map[string]any{
						"pop_clusters": []map[string]any{{
							"name":     "C1",
							"priority": 10,
							"servers":  []map[string]string{{"host": curPA}},
						}},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cc, err := newControlClient(srv.URL, "dev-1", "tok")
	if err != nil {
		t.Fatal(err)
	}
	store := newConfigStore(cc)
	if iaErr, paErr, attrErr := store.fetchInitial(context.Background(), true, true); iaErr != nil || paErr != nil || attrErr != nil {
		t.Fatalf("fetchInitial: ia=%v pa=%v attr=%v", iaErr, paErr, attrErr)
	}
	_, ia := store.snapshot("ia")
	_, ga := store.snapshot("ga")
	_, pa := store.snapshot("pa")
	if len(ia) != 1 || ia[0].Server != "https://ia1.example:2115" || len(ga) != 1 || len(pa) != 1 || pa[0].Server != "https://pa1.example:2117" {
		t.Fatalf("unexpected initial snapshot: ia=%+v ga=%+v pa=%+v", ia, ga, pa)
	}

	// Full control-plane outage: cached POPs must remain intact.
	mu.Lock()
	failAll = true
	mu.Unlock()
	store.refresh(context.Background(), true, true)
	_, ia = store.snapshot("ia")
	_, pa = store.snapshot("pa")
	if len(ia) != 1 || ia[0].Server != "https://ia1.example:2115" || len(pa) != 1 || pa[0].Server != "https://pa1.example:2117" {
		t.Fatalf("refresh error clobbered POPs: ia=%+v pa=%+v", ia, pa)
	}

	// Partial IA/GA failure (/configs/ia 503 + empty /configs/ia_ga_config) and empty PA must preserve cached POPs.
	mu.Lock()
	failAll = false
	failIA = true
	emptyPA = true
	mu.Unlock()
	store.refresh(context.Background(), true, true)
	_, ia = store.snapshot("ia")
	_, pa = store.snapshot("pa")
	if len(ia) != 1 || ia[0].Server != "https://ia1.example:2115" || len(pa) != 1 || pa[0].Server != "https://pa1.example:2117" {
		t.Fatalf("partial/empty refresh clobbered POPs: ia=%+v pa=%+v", ia, pa)
	}

	// Recovery updates POPs in memory.
	mu.Lock()
	failIA = false
	emptyPA = false
	iaHost = "https://ia2.example:2115"
	paHost = "https://pa2.example:2117"
	mu.Unlock()
	store.refresh(context.Background(), true, true)
	_, ia = store.snapshot("ia")
	_, pa = store.snapshot("pa")
	if len(ia) != 1 || ia[0].Server != "https://ia2.example:2115" || len(pa) != 1 || pa[0].Server != "https://pa2.example:2117" {
		t.Fatalf("refresh did not update POPs: ia=%+v pa=%+v", ia, pa)
	}
}

func TestListenAllLinesHotReloadAndSharedTCPForward(t *testing.T) {
	iaPOP1 := startFakeYunshuPOP(t, "ia-pop-1", false)
	iaPOP2 := startFakeYunshuPOP(t, "ia-pop-2", false)
	paPOP := startFakeYunshuPOP(t, "pa-pop-1", false)

	var (
		mu      sync.Mutex
		iaHosts = []string{iaPOP1.srv.URL}
		paHosts = []string{paPOP.srv.URL}
	)
	controlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		curIA := append([]string(nil), iaHosts...)
		curPA := append([]string(nil), paHosts...)
		mu.Unlock()

		switch r.URL.Path {
		case "/api/agent/v1/attributes":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"user_id": "u1"}})
		case "/api/agent/v1/configs/ia":
			servers := make([]map[string]string, 0, len(curIA))
			for _, h := range curIA {
				servers = append(servers, map[string]string{"host": h})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{"l1_proxy_servers": servers},
			})
		case "/api/agent/v1/configs/ia_ga_config":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{}})
		case "/api/agent/v1/configs/pa_v3":
			servers := make([]map[string]string, 0, len(curPA))
			for _, h := range curPA {
				servers = append(servers, map[string]string{"host": h, "sni": "ztna.example"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{
					"default_config": map[string]any{
						"pop_clusters": []map[string]any{{
							"name":     "SG",
							"priority": 50,
							"servers":  servers,
						}},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer controlSrv.Close()

	authPath := filepath.Join(t.TempDir(), defaultAuthFile)
	if err := saveAuth(authPath, &Auth{
		ControlServer: controlSrv.URL,
		CorpCode:      "acme",
		DeviceID:      "dev-1",
		Token:         "jwt-tok",
	}); err != nil {
		t.Fatal(err)
	}

	iaAddr := freeLocalAddr(t)
	gaAddr := freeLocalAddr(t)
	paAddr := freeLocalAddr(t)
	paFwdAddr := freeLocalAddr(t)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runListen(ctx, listenOptions{
			AuthPath: authPath,
			Specs: []listenSpec{
				{Listen: iaAddr, Line: "ia"},
				{Listen: gaAddr, Line: "ga"},
				{Listen: paAddr, Line: "pa"},
				{Listen: paFwdAddr, Line: "pa", Remote: "app.internal:443"},
			},
			RefreshInterval: 50 * time.Millisecond,
			MaxRetries:      4,
			minBackoff:      20 * time.Millisecond,
			maxBackoff:      50 * time.Millisecond,
			stableDuration:  50 * time.Millisecond,
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("runListen: %v", err)
		}
	})

	if got := waitForProxyResponse(t, iaAddr, "example.com:443", "hi-ia", "ia-pop-1|ia,tcp,example.com,443,"); !strings.HasSuffix(got, "|hi-ia") {
		t.Fatalf("unexpected IA response: %q", got)
	}
	if got := waitForProxyResponse(t, gaAddr, "accel.example:443", "hi-ga", "ia-pop-1|ga,tcp,accel.example,443,"); !strings.HasSuffix(got, "|hi-ga") {
		t.Fatalf("unexpected GA response: %q", got)
	}
	if got := waitForProxyResponse(t, paAddr, "corp.internal:443", "hi-pa", "pa-pop-1|pa,tcp,corp.internal,443,"); !strings.HasSuffix(got, "|hi-pa") {
		t.Fatalf("unexpected PA response: %q", got)
	}
	if got := waitForTCPForwardResponse(t, paFwdAddr, "hi-fwd", "pa-pop-1|pa,tcp,app.internal,443,"); !strings.HasSuffix(got, "|hi-fwd") {
		t.Fatalf("unexpected PA TCP forward response: %q", got)
	}
	if paPOP.connCount.Load() != 1 {
		t.Fatalf("PA mixed proxy and TCP forward should share 1 tunnel, got %d", paPOP.connCount.Load())
	}

	// Update IA/GA POP list in the control plane to iaPOP2; live tunnels must NOT swap.
	mu.Lock()
	iaHosts = []string{iaPOP2.srv.URL}
	mu.Unlock()

	time.Sleep(150 * time.Millisecond)
	if got := waitForProxyResponse(t, iaAddr, "stay.example:443", "still-1", "ia-pop-1|ia,tcp,stay.example,443,"); !strings.HasSuffix(got, "|still-1") {
		t.Fatalf("live IA tunnel should not swap before disconnect, got %q", got)
	}
	if iaPOP2.connCount.Load() != 0 {
		t.Fatalf("expected 0 connections to iaPOP2 while iaPOP1 is live, got %d", iaPOP2.connCount.Load())
	}

	// Drop iaPOP1; next reconnect must pick up iaPOP2 from updated in-memory config.
	iaPOP1.dropAll()
	if got := waitForProxyResponse(t, iaAddr, "after.example:443", "now-2", "ia-pop-2|ia,tcp,after.example,443,"); !strings.HasSuffix(got, "|now-2") {
		t.Fatalf("IA did not reconnect to updated POP: %q", got)
	}
	if got := waitForProxyResponse(t, gaAddr, "after-ga.example:443", "ga-2", "ia-pop-2|ga,tcp,after-ga.example,443,"); !strings.HasSuffix(got, "|ga-2") {
		t.Fatalf("GA did not reconnect to updated POP: %q", got)
	}
	if paPOP.connCount.Load() != 1 {
		t.Fatalf("PA should remain on its original tunnel, got %d", paPOP.connCount.Load())
	}
}

func TestListenIsolatesFailedGroupAndRefusesAllItsListeners(t *testing.T) {
	goodIA := startFakeYunshuPOP(t, "ia-good", false)
	badPA := startFakeYunshuPOP(t, "pa-bad", true)

	controlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/agent/v1/attributes":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"user_id": "u1"}})
		case "/api/agent/v1/configs/ia":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{"l1_proxy_servers": []map[string]string{{"host": goodIA.srv.URL}}},
			})
		case "/api/agent/v1/configs/ia_ga_config":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{}})
		case "/api/agent/v1/configs/pa_v3":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{
					"default_config": map[string]any{
						"pop_clusters": []map[string]any{{
							"name":     "BAD",
							"priority": 10,
							"servers":  []map[string]string{{"host": badPA.srv.URL}},
						}},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer controlSrv.Close()

	authPath := filepath.Join(t.TempDir(), defaultAuthFile)
	if err := saveAuth(authPath, &Auth{
		ControlServer: controlSrv.URL,
		CorpCode:      "acme",
		DeviceID:      "dev-1",
		Token:         "jwt-tok",
	}); err != nil {
		t.Fatal(err)
	}

	iaAddr := freeLocalAddr(t)
	paAddr := freeLocalAddr(t)
	paFwdAddr := freeLocalAddr(t)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runListen(ctx, listenOptions{
			AuthPath: authPath,
			Specs: []listenSpec{
				{Listen: iaAddr, Line: "ia"},
				{Listen: paAddr, Line: "pa"},
				{Listen: paFwdAddr, Line: "pa", Remote: "app.internal:443"},
			},
			RefreshInterval: time.Minute,
			MaxRetries:      2,
			minBackoff:      15 * time.Millisecond,
			maxBackoff:      30 * time.Millisecond,
			stableDuration:  50 * time.Millisecond,
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("runListen: %v", err)
		}
	})

	if got := waitForProxyResponse(t, iaAddr, "ok.example:443", "alive-1", "ia-good|ia,tcp,ok.example,443,"); !strings.HasSuffix(got, "|alive-1") {
		t.Fatalf("unexpected IA response: %q", got)
	}

	// Wait until PA exhausts 1 initial + 2 retries = 3 attempts and closes both of its listeners.
	deadline := time.Now().Add(5 * time.Second)
	for badPA.rejectedCount.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if attempts := badPA.rejectedCount.Load(); attempts != 3 {
		t.Fatalf("expected 3 rejected PA attempts, got %d", attempts)
	}
	waitForConnRefused(t, paAddr)
	waitForConnRefused(t, paFwdAddr)

	if got := waitForProxyResponse(t, iaAddr, "ok.example:443", "alive-2", "ia-good|ia,tcp,ok.example,443,"); !strings.HasSuffix(got, "|alive-2") {
		t.Fatalf("IA should stay healthy after PA failed, got %q", got)
	}
}

func TestListenExitsWhenAllGroupsFail(t *testing.T) {
	badPA := startFakeYunshuPOP(t, "pa-bad", true)

	controlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/agent/v1/attributes":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"user_id": "u1"}})
		case "/api/agent/v1/configs/pa_v3":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{
					"default_config": map[string]any{
						"pop_clusters": []map[string]any{{
							"name":     "BAD",
							"priority": 10,
							"servers":  []map[string]string{{"host": badPA.srv.URL}},
						}},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer controlSrv.Close()

	authPath := filepath.Join(t.TempDir(), defaultAuthFile)
	if err := saveAuth(authPath, &Auth{
		ControlServer: controlSrv.URL,
		CorpCode:      "acme",
		DeviceID:      "dev-1",
		Token:         "jwt-tok",
	}); err != nil {
		t.Fatal(err)
	}

	err := runListen(context.Background(), listenOptions{
		AuthPath:        authPath,
		Specs:           []listenSpec{{Listen: freeLocalAddr(t), Line: "pa"}},
		RefreshInterval: time.Minute,
		MaxRetries:      1,
		minBackoff:      10 * time.Millisecond,
		maxBackoff:      20 * time.Millisecond,
		stableDuration:  50 * time.Millisecond,
	})
	if err == nil || !strings.Contains(err.Error(), "gave up after 1 retries") {
		t.Fatalf("expected retry exhaustion error, got %v", err)
	}
	if got := badPA.rejectedCount.Load(); got != 2 {
		t.Fatalf("expected 2 PA attempts (1 initial + 1 retry), got %d", got)
	}
}

func TestListenStartupPartialPOPFailureClosesListenerAndStopsPolling(t *testing.T) {
	goodIA := startFakeYunshuPOP(t, "ia-good", false)
	var paFetches atomic.Int32

	controlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/agent/v1/attributes":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"user_id": "u1"}})
		case "/api/agent/v1/configs/ia":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{"l1_proxy_servers": []map[string]string{{"host": goodIA.srv.URL}}},
			})
		case "/api/agent/v1/configs/ia_ga_config":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{}})
		case "/api/agent/v1/configs/pa_v3":
			paFetches.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer controlSrv.Close()

	authPath := filepath.Join(t.TempDir(), defaultAuthFile)
	if err := saveAuth(authPath, &Auth{
		ControlServer: controlSrv.URL,
		CorpCode:      "acme",
		DeviceID:      "dev-1",
		Token:         "jwt-tok",
	}); err != nil {
		t.Fatal(err)
	}

	iaAddr := freeLocalAddr(t)
	paAddr := freeLocalAddr(t)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runListen(ctx, listenOptions{
			AuthPath: authPath,
			Specs: []listenSpec{
				{Listen: iaAddr, Line: "ia"},
				{Listen: paAddr, Line: "pa"},
			},
			RefreshInterval: 40 * time.Millisecond,
			MaxRetries:      2,
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("runListen: %v", err)
		}
	})

	if got := waitForProxyResponse(t, iaAddr, "ok.example:443", "hi", "ia-good|ia,tcp,ok.example,443,"); !strings.HasSuffix(got, "|hi") {
		t.Fatalf("unexpected IA response: %q", got)
	}
	waitForConnRefused(t, paAddr)

	time.Sleep(150 * time.Millisecond)
	if got := paFetches.Load(); got != 1 {
		t.Fatalf("expected pa_v3 to be fetched only once at startup, got %d", got)
	}
}

func TestListenPinnedServerSurvivesInitialPOPFetchError(t *testing.T) {
	pinnedPA := startFakeYunshuPOP(t, "pa-pinned", false)

	controlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/agent/v1/attributes":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"user_id": "u1"}})
		case "/api/agent/v1/configs/pa_v3":
			http.Error(w, "pa_v3 down", http.StatusServiceUnavailable)
		default:
			http.NotFound(w, r)
		}
	}))
	defer controlSrv.Close()

	authPath := filepath.Join(t.TempDir(), defaultAuthFile)
	if err := saveAuth(authPath, &Auth{
		ControlServer: controlSrv.URL,
		CorpCode:      "acme",
		DeviceID:      "dev-1",
		Token:         "jwt-tok",
	}); err != nil {
		t.Fatal(err)
	}

	paAddr := freeLocalAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runListen(ctx, listenOptions{
			AuthPath:        authPath,
			Specs:           []listenSpec{{Listen: paAddr, Line: "pa", Server: pinnedPA.srv.URL}},
			RefreshInterval: time.Minute,
			MaxRetries:      2,
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("runListen: %v", err)
		}
	})

	if got := waitForProxyResponse(t, paAddr, "corp.internal:443", "pin", "pa-pinned|pa,tcp,corp.internal,443,"); !strings.HasSuffix(got, "|pin") {
		t.Fatalf("unexpected pinned PA response: %q", got)
	}
}

func TestListenResetsRetriesAfterStableConnection(t *testing.T) {
	pop := startFakeYunshuPOP(t, "ia-flaky", false)
	pop.rejectRemaining.Store(1) // fail attempt 1, allow attempt 2

	controlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/agent/v1/attributes":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"user_id": "u1"}})
		case "/api/agent/v1/configs/ia":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{"l1_proxy_servers": []map[string]string{{"host": pop.srv.URL}}},
			})
		case "/api/agent/v1/configs/ia_ga_config":
			_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer controlSrv.Close()

	authPath := filepath.Join(t.TempDir(), defaultAuthFile)
	if err := saveAuth(authPath, &Auth{
		ControlServer: controlSrv.URL,
		CorpCode:      "acme",
		DeviceID:      "dev-1",
		Token:         "jwt-tok",
	}); err != nil {
		t.Fatal(err)
	}

	iaAddr := freeLocalAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runListen(ctx, listenOptions{
			AuthPath:        authPath,
			Specs:           []listenSpec{{Listen: iaAddr, Line: "ia"}},
			RefreshInterval: time.Minute,
			MaxRetries:      1,
			minBackoff:      20 * time.Millisecond,
			maxBackoff:      40 * time.Millisecond,
			stableDuration:  60 * time.Millisecond,
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("runListen: %v", err)
		}
	})

	if got := waitForProxyResponse(t, iaAddr, "stable.example:443", "first", "ia-flaky|ia,tcp,stable.example,443,"); !strings.HasSuffix(got, "|first") {
		t.Fatalf("unexpected first connected response: %q", got)
	}
	if got := pop.rejectedCount.Load(); got != 1 {
		t.Fatalf("expected 1 rejected attempt before first connect, got %d", got)
	}

	// Keep the tunnel up past stableDuration so consecutive failure count resets.
	time.Sleep(100 * time.Millisecond)

	// Fail attempt 3, then allow attempt 4. If failures did not reset, attempt 3 would exhaust MaxRetries=1.
	pop.rejectRemaining.Store(1)
	pop.dropAll()

	if got := waitForProxyResponse(t, iaAddr, "recovered.example:443", "second", "ia-flaky|ia,tcp,recovered.example,443,"); !strings.HasSuffix(got, "|second") {
		t.Fatalf("expected tunnel to recover after failure counter reset, got %q", got)
	}
	if got := pop.rejectedCount.Load(); got != 2 {
		t.Fatalf("expected 2 total rejected attempts across both cycles, got %d", got)
	}
}
