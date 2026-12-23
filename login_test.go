package main

import (
	"bytes"
	"cmp"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoginFlow(t *testing.T) {
	var (
		state      string
		tokenCalls int
	)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /innerApi/v1/spa/authServer/corpMetadata", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("corp_code") != "acme" {
			t.Errorf("corp_code = %q, want acme", q.Get("corp_code"))
		}
		if q.Get("source_id") == "" {
			state = q.Get("linux_state")
			_, _ = io.WriteString(w, `{"code":200,"data":{"authUrl":"https://idp.example/initial","idenSourceList":[{"source_id":"idsr_1","auth_name":"acme"}]}}`)
			return
		}
		if q.Get("source_id") != "idsr_1" || q.Get("linux_state") != state {
			t.Errorf("second corpMetadata query = %v, want source_id idsr_1 and linux_state %q", q, state)
		}
		_, _ = fmt.Fprintf(w, `{"code":200,"data":{"authUrl":"https://idp.example/sso?state=%s"}}`, state)
	})
	mux.HandleFunc("GET /innerApi/v1/spa/authServer/linux/token", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("linux_state"); got != state {
			t.Errorf("token linux_state = %q, want %q", got, state)
		}
		if tokenCalls++; tokenCalls == 1 {
			_, _ = io.WriteString(w, `{"code":-102,"message":"invalid param","detail":"pending","data":null}`)
			return
		}
		_, _ = io.WriteString(w, `{"code":200,"data":"jwt-test-token"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	var stdout bytes.Buffer
	auth, err := runLoginFlow(t.Context(), loginOptions{
		ControlServer: srv.URL,
		CorpCode:      "acme",
		DeviceID:      "dev-123",
		Timeout:       5 * time.Second,
		NoBrowser:     true,
		Out:           &stdout,
	})
	if err != nil {
		t.Fatal(err)
	}
	if state == "" || !strings.Contains(stdout.String(), "https://idp.example/sso?state="+state) {
		t.Fatalf("state = %q, stdout missing auth URL: %s", state, stdout.String())
	}
	want := Auth{ControlServer: srv.URL, CorpCode: "acme", SourceID: "idsr_1", DeviceID: "dev-123", Token: "jwt-test-token"}
	if *auth != want {
		t.Fatalf("auth = %+v, want %+v", *auth, want)
	}
}

func TestLoginMultipleSourcesRequiresFlag(t *testing.T) {
	srv := serveJSON(t, map[string]string{
		"GET /innerApi/v1/spa/authServer/corpMetadata": `{"code":200,"data":{"idenSourceList":[{"source_id":"src_a","auth_name":"Google"},{"source_id":"src_b","auth_name":"Okta"}]}}`,
	})
	_, err := runLoginFlow(t.Context(), loginOptions{ControlServer: srv.URL, CorpCode: "acme", NoBrowser: true})
	if err == nil || !strings.Contains(err.Error(), "--source-id") || !strings.Contains(err.Error(), "src_a") {
		t.Fatalf("expected --source-id guidance error, got %v", err)
	}
}

func TestLoginReuseSession(t *testing.T) {
	var checks atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/agent/v1/attributes", func(w http.ResponseWriter, r *http.Request) {
		checks.Add(1)
		if r.Header.Get("Authorization") != "Bearer live" {
			_, _ = io.WriteString(w, `{"code":401,"message":"Unauthorized","data":null}`)
			return
		}
		_, _ = io.WriteString(w, `{"code":0,"data":{}}`)
	})
	mux.HandleFunc("GET /innerApi/v1/spa/authServer/corpMetadata", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"code":200,"data":{"authUrl":"https://idp.example/sso"}}`)
	})
	mux.HandleFunc("GET /innerApi/v1/spa/authServer/linux/token", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"code":200,"data":"fresh"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cases := []struct {
		name       string
		token      string
		opts       loginOptions
		wantChecks int32
		wantToken  string
	}{
		{name: "valid session", token: "live", wantChecks: 1, wantToken: "live"},
		{name: "same server with trailing slash", token: "live", opts: loginOptions{ControlServer: srv.URL + "/"}, wantChecks: 1, wantToken: "live"},
		{name: "rejected session", token: "expired", wantChecks: 1, wantToken: "fresh"},
		{name: "forced", token: "live", opts: loginOptions{Force: true}, wantToken: "fresh"},
		{name: "different corp", token: "live", opts: loginOptions{CorpCode: "other"}, wantToken: "fresh"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checks.Store(0)
			authPath := filepath.Join(t.TempDir(), defaultAuthFile)
			want := Auth{ControlServer: srv.URL, CorpCode: "acme", DeviceID: "dev-1", SourceID: "src-1", Token: tc.token}
			if err := saveAuth(authPath, &want); err != nil {
				t.Fatal(err)
			}
			opts := tc.opts
			opts.Timeout, opts.NoBrowser, opts.Out = 5*time.Second, true, t.Output()
			if err := runLogin(t.Context(), authPath, opts); err != nil {
				t.Fatal(err)
			}

			want.CorpCode = cmp.Or(opts.CorpCode, want.CorpCode)
			want.Token = tc.wantToken
			got, err := loadAuth(authPath)
			if err != nil {
				t.Fatal(err)
			}
			if *got != want || checks.Load() != tc.wantChecks {
				t.Fatalf("auth = %+v, checks = %d; want %+v, %d", *got, checks.Load(), want, tc.wantChecks)
			}
		})
	}
}

func TestSaveAuthIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), defaultAuthFile)
	if err := saveAuth(path, &Auth{Token: "secret"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("auth file perm = %o, want 600", perm)
	}
}
