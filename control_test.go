package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

// serveJSON starts a control plane answering each "METHOD /path" pattern with a fixed body.
func serveJSON(t *testing.T, responses map[string]string) *httptest.Server {
	mux := http.NewServeMux()
	for pattern, body := range responses {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchUserAttr(t *testing.T) {
	srv := serveJSON(t, map[string]string{
		"POST /api/agent/v1/attributes": `{"code":0,"message":"Success","data":{"user_id":"emp_1"}}`,
	})
	cc, err := newControlClient(srv.URL, "dev-1", "jwt-tok")
	if err != nil {
		t.Fatal(err)
	}
	attr, err := cc.fetchUserAttr(t.Context())
	if err != nil || string(attr) != `{"user_id":"emp_1"}` {
		t.Fatalf("fetchUserAttr = %s, err=%v", attr, err)
	}
}

func TestFetchUserInfoAndTerminals(t *testing.T) {
	srv := serveJSON(t, map[string]string{
		"GET /innerApi/v1/idp/userinfo": `{"code":200,"data":{"employee_id":"emp_1","user_name":"Alice","email":"alice@example.com","departments":[{"name":"eng"}]}}`,
		"GET /innerApi/v1/spaController/terminal/ops/getDeviceList": `{"code":200,"data":{"terminals":[` +
			`{"dev_sn":"other","is_self":0,"te_name":"other-box"},` +
			`{"dev_sn":"dev-1","is_self":1,"te_name":"my-box","extra":42}` +
			`]}}`,
	})
	cc, err := newControlClient(srv.URL, "dev-1", "jwt-tok")
	if err != nil {
		t.Fatal(err)
	}
	info, err := cc.fetchUserInfo(t.Context())
	if err != nil || info.UserName != "Alice" || info.Email != "alice@example.com" || len(info.Departments) != 1 || info.Departments[0].Name != "eng" {
		t.Fatalf("fetchUserInfo = %+v, err=%v", info, err)
	}
	terms, err := cc.fetchTerminals(t.Context())
	if err != nil || len(terms) != 2 {
		t.Fatalf("fetchTerminals = %d, err=%v", len(terms), err)
	}
	want := `{"dev_sn":"dev-1","is_self":1,"te_name":"my-box","extra":42}`
	if got := selectSelfTerminal(terms, cc.deviceID); string(got) != want {
		t.Fatalf("selectSelfTerminal = %s; want %s", got, want)
	}
}

func TestFetchPortalURLs(t *testing.T) {
	srv := serveJSON(t, map[string]string{
		"GET /api/agent/v1/corpInfo": `{"code":200,"data":{` +
			`"app_workbench_url":"https://ztna.example/wb-fallback",` +
			`"portal_app_workbench_url":"https://ztna.example/wb",` +
			`"software_repo_url":"https://ztna.example/sw",` +
			`"permission_request_url":"https://ztna.example/perm",` +
			`"isolation_box_url":"https://ztna.example/iso",` +
			`"guest_apply_url":"https://ztna.example/guest"` +
			`}}`,
	})
	cc, err := newControlClient(srv.URL, "dev-1", "jwt-tok")
	if err != nil {
		t.Fatal(err)
	}
	urls, err := cc.fetchPortalURLs(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for page, want := range map[string]string{
		"":           "https://ztna.example/wb",
		"workbench":  "https://ztna.example/wb",
		"software":   "https://ztna.example/sw",
		"permission": "https://ztna.example/perm",
		"isolation":  "https://ztna.example/iso",
		"guest":      "https://ztna.example/guest",
	} {
		if got := urls.page(page); got != want {
			t.Errorf("page(%q) = %q, want %q", page, got, want)
		}
	}
	urls.PortalAppWorkbenchURL = ""
	if got := urls.page("workbench"); got != "https://ztna.example/wb-fallback" {
		t.Errorf("workbench fallback = %q", got)
	}
}

func TestFetchPOPs(t *testing.T) {
	srv := serveJSON(t, map[string]string{
		"GET /api/agent/v1/configs/ia": `{"code":0,"data":{"l1_proxy_servers":[
			{"host":"https://ia1.example:2115"},
			{"host":"https://ia2.example:2115"}
		]}}`,
		"GET /api/agent/v1/configs/ia_ga_config": `{"code":0,"data":{"ga_clusters":[
			{"priority":50,"pops":[{"server":"https://ia2.example:2115","region":"asia-sg"}]}
		]}}`,
		"POST /api/agent/v1/configs/pa_v3": `{"code":0,"data":{"default_config":{"pop_clusters":[
			{"name":"LOW","priority":10,"servers":[{"host":"https://pa-low.example:2117","region":"us"}]},
			{"name":"HIGH","priority":60,"servers":[{"host":"https://pa-high.example:2117","region":"sg"}]}
		]}}}`,
	})
	cc, err := newControlClient(srv.URL, "dev-1", "jwt-tok")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		line string
		want []POP
	}{
		{line: "ia", want: []POP{
			{Server: "https://ia1.example:2115"},
			{Server: "https://ia2.example:2115"},
		}},
		{line: "ga", want: []POP{ // its own, then the other IA POPs
			{Server: "https://ia2.example:2115", Region: "asia-sg"},
			{Server: "https://ia1.example:2115"},
		}},
		{line: "pa", want: []POP{ // by priority
			{Server: "https://pa-high.example:2117", Region: "sg", Cluster: "HIGH"},
			{Server: "https://pa-low.example:2117", Region: "us", Cluster: "LOW"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.line, func(t *testing.T) {
			got, err := cc.fetchLine(t.Context(), tc.line)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got.POPs, tc.want) {
				t.Fatalf("got %+v, want %+v", got.POPs, tc.want)
			}
		})
	}
}

func TestConnGroupsExtraInfo(t *testing.T) {
	available := []ConnGroup{
		{GroupID: "cgrp_us", Name: "us"},
		{GroupID: "cgrp_hk", Name: "hk"},
		{GroupID: "cgrp_sg", Name: "sg-egress"},
	}
	got, err := connGroupsExtraInfo("us,cgrp_sg,cgrp_us", available)
	want := `{"acc_conn_groups":[],"bypass_adv_policy":false,"pa_conn_groups":["cgrp_us","cgrp_sg"]}`
	if err != nil || string(got) != want {
		t.Fatalf("connGroupsExtraInfo = %s, err=%v; want %s", got, err, want)
	}
	if _, err := connGroupsExtraInfo("us,nonexistent", available); err == nil {
		t.Fatal("expected error for unknown group")
	}
}

func TestSelectPOP(t *testing.T) {
	first := POP{Server: "https://pop1.example:2117"}
	second := POP{Server: "https://pop2.example:2117"}
	cases := []struct {
		name     string
		override string
		want     POP
	}{
		{name: "defaults to first", want: first},
		{name: "known host", override: "pop2.example:2117", want: second},
		{name: "unknown URL", override: "https://custom.example:2115", want: POP{Server: "https://custom.example:2115"}},
		{name: "unknown host", override: "198.51.100.10:2117", want: POP{Server: "https://198.51.100.10:2117"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := selectPOP([]POP{first, second}, "pa", tc.override)
			if err != nil || got != tc.want {
				t.Fatalf("selectPOP(%q) = %+v, err=%v; want %+v", tc.override, got, err, tc.want)
			}
		})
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
		{Server: "https://" + liveAddr, Region: "live"},
	}
	winPOP, winConn, err := racePOPs(context.Background(), pops)
	if err != nil {
		t.Fatalf("racePOPs: %v", err)
	}
	defer winConn.Close()
	if winPOP.Region != "live" {
		t.Fatalf("unexpected winning POP: %+v", winPOP)
	}
	if sni := <-seenSNI; sni != "" {
		t.Fatalf("TLS SNI = %q, want none", sni)
	}

	if _, _, err := racePOPs(context.Background(), []POP{{Server: "https://" + brokenLn.Addr().String()}}); err == nil {
		t.Fatal("expected error when all POPs fail TLS")
	}
}
