package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestLoginFlowAndStatePersistence(t *testing.T) {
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
						"conn_groups": []map[string]any{
							{"group_id": "cgrp_us", "name": "us", "region": "us", "type": "optional", "usage": 1},
						},
					},
				},
			})

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	state, err := runLoginFlow(context.Background(), loginOptions{
		ControlServer: srv.URL,
		CorpCode:      "acme",
		DeviceID:      "dev-123",
		Timeout:       5 * time.Second,
		NoBrowser:     true,
		Out:           &stdout,
		ErrOut:        &stderr,
	})
	if err != nil {
		t.Fatalf("runLoginFlow: %v (stderr: %s)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "https://idp.example/sso?state=") {
		t.Fatalf("stdout missing auth URL: %s", stdout.String())
	}
	if state.Token != "jwt-test-token" || state.DeviceID != "dev-123" || state.SourceID != "idsr_1" {
		t.Fatalf("unexpected state: %+v", state)
	}
	if len(state.ConnGroups) != 1 || state.ConnGroups[0].GroupID != "cgrp_us" || state.ConnGroups[0].Name != "us" {
		t.Fatalf("unexpected ConnGroups: %+v", state.ConnGroups)
	}
	if len(state.IA) != 2 || state.IA[0].Server != "https://ia1.example:2115" ||
		state.IA[1].Region != "asia-sg" || state.IA[1].SNI != "ztna.example" || state.IA[1].Priority != 50 {
		t.Fatalf("unexpected IA POPs: %+v", state.IA)
	}
	if len(state.PA) != 2 || state.PA[0].Server != "https://pa-high.example:2117" || state.PA[0].SNI != "ztna.example" {
		t.Fatalf("unexpected PA POPs (priority sort): %+v", state.PA)
	}

	prev := &State{
		PA: []POP{{Server: "https://pa-high.example:2117", Fingerprint: "pinned-fp="}},
	}
	state.preserveFingerprints(prev)

	path := filepath.Join(t.TempDir(), defaultStateFile)
	if err := saveState(path, state); err != nil {
		t.Fatalf("saveState: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("state file perm = %o, want 600", perm)
	}
	loaded, err := loadState(path)
	if err != nil {
		t.Fatalf("loadState: %v", err)
	}
	pop, err := loaded.selectPOP("pa", "")
	if err != nil {
		t.Fatalf("selectPOP pa: %v", err)
	}
	if pop.Server != "https://pa-high.example:2117" || pop.Fingerprint != "pinned-fp=" || pop.SNI != "ztna.example" {
		t.Fatalf("selectPOP pa = %+v", pop)
	}
	popByHost, err := loaded.selectPOP("pa", "pa-high.example:2117")
	if err != nil || popByHost.Fingerprint != "pinned-fp=" {
		t.Fatalf("selectPOP override by host = %+v, err=%v", popByHost, err)
	}
	customPop, err := loaded.selectPOP("ia", "https://custom.example:2115")
	if err != nil || customPop.Server != "https://custom.example:2115" {
		t.Fatalf("selectPOP custom = %+v, err=%v", customPop, err)
	}
	barePop, err := loaded.selectPOP("pa", "198.51.100.10:2117")
	if err != nil || barePop.Server != "https://198.51.100.10:2117" {
		t.Fatalf("selectPOP bare host:port = %+v, err=%v", barePop, err)
	}
	gaPop, err := loaded.selectPOP("ga", "")
	if err != nil || gaPop.Server != "https://ia1.example:2115" {
		t.Fatalf("selectPOP ga = %+v, err=%v", gaPop, err)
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

func TestRefreshState(t *testing.T) {
	t.Run("updates attr and POPs while preserving pinned fingerprint", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer saved-jwt" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			switch r.URL.Path {
			case "/api/agent/v1/attributes":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code": 0,
					"data": map[string]any{"version": "2", "iden_source_id": "idsr_backfill"},
				})
			case "/api/agent/v1/configs/ia":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code": 0,
					"data": map[string]any{
						"l1_proxy_servers": []map[string]string{{"host": "https://ia-new.example:2115"}},
					},
				})
			case "/api/agent/v1/configs/pa_v3":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code": 0,
					"data": map[string]any{
						"default_config": map[string]any{
							"pop_clusters": []map[string]any{{
								"name":     "C1",
								"priority": 50,
								"servers":  []map[string]string{{"host": "https://pa1.example:2117", "sni": "ztna.example"}},
							}},
							"conn_groups": []map[string]any{
								{"group_id": "cgrp_hk", "name": "hk", "region": "hk", "type": "optional", "usage": 1},
							},
						},
					},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		prev := &State{
			ControlServer: srv.URL,
			CorpCode:      "acme",
			DeviceID:      "dev-1",
			Token:         "saved-jwt",
			PA:            []POP{{Server: "https://pa1.example:2117", Fingerprint: "keep-fp="}},
		}
		var stderr bytes.Buffer
		next, err := refreshState(context.Background(), prev, &stderr)
		if err != nil {
			t.Fatalf("refreshState: %v", err)
		}
		if next.Token != "saved-jwt" || next.CorpCode != "acme" || next.DeviceID != "dev-1" || next.SourceID != "idsr_backfill" {
			t.Fatalf("unexpected identity fields: %+v", next)
		}
		if len(next.ConnGroups) != 1 || next.ConnGroups[0].GroupID != "cgrp_hk" {
			t.Fatalf("unexpected ConnGroups: %+v", next.ConnGroups)
		}
		if len(next.IA) != 1 || next.IA[0].Server != "https://ia-new.example:2115" {
			t.Fatalf("unexpected IA: %+v", next.IA)
		}
		if len(next.PA) != 1 || next.PA[0].Fingerprint != "keep-fp=" {
			t.Fatalf("expected preserved PA fingerprint, got %+v", next.PA)
		}
		if !strings.Contains(string(next.UserAttr), `"version":"2"`) {
			t.Fatalf("unexpected UserAttr: %s", string(next.UserAttr))
		}
	})

	t.Run("fails without overwriting when all endpoints return 401", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}))
		defer srv.Close()

		prev := &State{ControlServer: srv.URL, DeviceID: "dev-1", Token: "revoked-jwt"}
		var stderr bytes.Buffer
		if _, err := refreshState(context.Background(), prev, &stderr); err == nil {
			t.Fatal("expected error on 401")
		}
	})
}
