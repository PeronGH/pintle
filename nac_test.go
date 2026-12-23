package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchNACProfile(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/v1/nac/get_profile" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("account_version") != "v2" {
			t.Errorf("account_version = %q, want v2", r.URL.Query().Get("account_version"))
		}
		if got := r.Header.Get("Authorization"); got != "Bearer jwt-tok" {
			t.Errorf("Authorization = %q", got)
		}
		if !strings.Contains(r.Header.Get("Cookie"), "__Host-brizoo-token=jwt-tok") {
			t.Errorf("Cookie = %q", r.Header.Get("Cookie"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code":    200,
			"message": "Success",
			"data": map[string]any{
				"te_id":           "ygy_sn_dev-1",
				"account_version": "v2",
				"wire_profile": map[string]any{
					"user_data": "\n\t\tanonymous-identity=user@example.com\n\t\teap=peap\n\t\tidentity=user@example.com|ygy_sn_dev-1\n\t\tpassword=secret123\n\t\tphase2-auth=mschapv2\n\t\tdomain-suffix-match=radius.example.com\n\t",
					"config":    "",
				},
				"wifi_profile": []map[string]any{
					{
						"ss_id":     "Corp-WiFi",
						"is_hidden": true,
						"user_data": "\n\t\tanonymous-identity=user@example.com\n\t\teap=peap\n\t\tssid=Corp-WiFi\n\t\tidentity=user@example.com|ygy_sn_dev-1\n\t\tpassword=secret123\n\t\tphase2-auth=mschapv2\n\t",
						"config":    "",
					},
				},
			},
		})
	}))
	defer srv.Close()

	cc := &controlClient{
		baseURL:  srv.URL,
		deviceID: "dev-1",
		token:    "jwt-tok",
		http:     srv.Client(),
	}
	prof, err := cc.fetchNACProfile(context.Background(), "v2")
	if err != nil {
		t.Fatalf("fetchNACProfile: %v", err)
	}
	if prof.TerminalID != "ygy_sn_dev-1" || prof.AccountVersion != "v2" {
		t.Fatalf("unexpected header fields: %+v", prof)
	}
	if prof.Wired == nil || prof.Wired.EAP != "peap" || prof.Wired.Phase2Auth != "mschapv2" ||
		prof.Wired.Identity != "user@example.com|ygy_sn_dev-1" || prof.Wired.Password != "secret123" ||
		prof.Wired.Extra["domain-suffix-match"] != "radius.example.com" {
		t.Fatalf("unexpected wired profile: %+v", prof.Wired)
	}
	if len(prof.WiFi) != 1 || prof.WiFi[0].SSID != "Corp-WiFi" || !prof.WiFi[0].Hidden || prof.WiFi[0].Password != "secret123" {
		t.Fatalf("unexpected wifi profiles: %+v", prof.WiFi)
	}
}
