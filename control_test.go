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

func TestFetchPOPs(t *testing.T) {
	srv := serveJSON(t, map[string]string{
		"GET /api/agent/v1/configs/ia": `{"code":0,"data":{"l1_proxy_servers":[
			{"host":"https://ia1.example:2115"},
			{"host":"https://ia2.example:2115"}
		]}}`,
		"GET /api/agent/v1/configs/ia_ga_config": `{"code":0,"data":{"ga_clusters":[
			{"priority":50,"pops":[{"server":"https://ia2.example:2115","sni":"ztna.example","region":"asia-sg"}]}
		]}}`,
		"POST /api/agent/v1/configs/pa_v3": `{"code":0,"data":{"default_config":{"pop_clusters":[
			{"name":"LOW","priority":10,"servers":[{"host":"https://pa-low.example:2117","sni":"ztna.example","region":"us"}]},
			{"name":"HIGH","priority":60,"servers":[{"host":"https://pa-high.example:2117","sni":"ztna.example","region":"sg"}]}
		]}}}`,
	})
	cc, err := newControlClient(srv.URL, "dev-1", "jwt-tok")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		fetch func(context.Context) ([]POP, error)
		want  []POP
	}{
		{name: "ia pops only", fetch: cc.fetchIAPOPs, want: []POP{
			{Server: "https://ia1.example:2115"},
			{Server: "https://ia2.example:2115"},
		}},
		{name: "ga pops only", fetch: cc.fetchGAPOPs, want: []POP{
			{Server: "https://ia2.example:2115", SNI: "ztna.example", Region: "asia-sg", Priority: 50},
		}},
		{name: "pa sorted by priority", fetch: cc.fetchPAPOPs, want: []POP{
			{Server: "https://pa-high.example:2117", SNI: "ztna.example", Region: "sg", Cluster: "HIGH", Priority: 60},
			{Server: "https://pa-low.example:2117", SNI: "ztna.example", Region: "us", Cluster: "LOW", Priority: 10},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.fetch(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestResolveConnGroups(t *testing.T) {
	avail := []ConnGroup{
		{GroupID: "cgrp_us", Name: "us", Type: "optional"},
		{GroupID: "cgrp_hk", Name: "hk", Type: "optional"},
		{GroupID: "cgrp_sg", Name: "sg-egress", Type: "default"},
	}

	if got, err := resolveConnGroups(nil, avail); err != nil || got != nil {
		t.Fatalf("empty groups: got %s, err=%v", got, err)
	}
	got, err := resolveConnGroups([]string{"us", "cgrp_sg", "cgrp_us"}, avail)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"bypass_adv_policy":false,"pa_conn_groups":["cgrp_us","cgrp_sg"],"acc_conn_groups":[]}`
	if string(got) != want {
		t.Fatalf("resolveConnGroups = %s, want %s", got, want)
	}
	if _, err := resolveConnGroups([]string{"nonexistent"}, avail); err == nil {
		t.Fatal("expected error for unknown group")
	}
}

func TestFetchRoutingRules(t *testing.T) {
	srv := serveJSON(t, map[string]string{
		"POST /api/agent/v1/configs/pa_v3": `{"code":0,"data":{"default_config":{
			"redirect_nets":{"pa_apps":{"domains":[{"list":["*.corp.internal"],"tcp_ports":["443"]}],"ips":[{"list":["10.20.0.0/16"]}]}},
			"ignore_nets":{"ips":["198.51.100.1/32"]}
		}}}`,
		"GET /api/agent/v1/configs/ia": `{"code":0,"data":{
			"redirect_nets":[{"domains":["mail.example.com"]}],
			"ignore_nets":{"domains":["*.localdomain"]}
		}}`,
		"GET /api/agent/v1/configs/ia_ga_config": `{"code":0,"data":{
			"global_accelerate_config":{"drainage_location":["cn-!cn"]},
			"bypass_apps":{"domains":[{"list":["sp.eagleyun.cn"]}]},
			"block_apps":{"domains":[{"list":["blocked.example"]}]}
		}}`,
	})
	cc, err := newControlClient(srv.URL, "dev-1", "jwt-tok")
	if err != nil {
		t.Fatal(err)
	}

	all, err := cc.fetchRoutingRules(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	if all.PA == nil || len(all.PA.PAApps.Domains) != 1 || all.PA.PAApps.Domains[0].List[0] != "*.corp.internal" {
		t.Fatalf("unexpected PA rules: %+v", all.PA)
	}
	if all.IA == nil || !slices.Equal(all.IA.Domains, []string{"mail.example.com"}) {
		t.Fatalf("unexpected IA rules: %+v", all.IA)
	}
	if all.GA == nil || !slices.Equal(all.GA.DrainageLocation, []string{"cn-!cn"}) || len(all.GA.BlockApps.Domains) != 1 {
		t.Fatalf("unexpected GA rules: %+v", all.GA)
	}

	paOnly, err := cc.fetchRoutingRules(t.Context(), "pa")
	if err != nil {
		t.Fatal(err)
	}
	if paOnly.PA == nil || paOnly.IA != nil || paOnly.GA != nil {
		t.Fatalf("expected only PA rules, got %+v", paOnly)
	}
}

func TestSelectPOP(t *testing.T) {
	first := POP{Server: "https://pop1.example:2117", SNI: "ztna.example"}
	second := POP{Server: "https://pop2.example:2117", SNI: "ztna.example"}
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
