package main

import (
	"encoding/json"
	"testing"
)

func TestLineRules(t *testing.T) {
	var raw rawRules
	if err := json.Unmarshal([]byte(`{
		"redirect_nets": {
			"pa_apps": {
				"domains": [
					{"list": ["*.corp.test"], "tcp_ports": ["80", "1000-2000"]},
					{"list": ["both.test"], "tcp_ports": ["443"], "udp_ports": ["1-65535"]}
				],
				"ips": [{"list": ["10.20.0.0/16"], "tcp_ports": ["1-65535"]}]
			},
			"unknown_name": {"domains": ["bare.test"]}
		},
		"acc_apps": {"domains": [{"list": ["acc.test"], "tcp_ports": ["443"]}]},
		"ignore_nets": {"domains": ["skip.corp.test"], "ips": ["10.20.1.0/24"]},
		"bypass_apps": {"domains": [{"list": ["control.corp.test:1443"], "tcp_ports": ["1-65535"]}]},
		"unknown_field": 1
	}`), &raw); err != nil {
		t.Fatal(err)
	}
	rules, err := raw.parse()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		network, address string
		want             bool
	}{
		{"tcp", "a.corp.test:80", true},
		{"tcp", "A.Corp.Test.:1500", true},
		{"tcp", "a.corp.test:81", false},
		{"udp", "a.corp.test:80", false},
		{"tcp", "corp.test:80", false},
		{"tcp", "notcorp.test:80", false},
		{"udp", "both.test:443", true},
		{"udp", "bare.test:9", true},
		{"tcp", "acc.test:443", true},
		{"tcp", "skip.corp.test:80", false},
		{"tcp", "control.corp.test:1443", false},
		{"tcp", "control.corp.test:80", true},
		{"tcp", "10.20.0.1:22", true},
		{"tcp", "[::ffff:10.20.0.1]:22", true},
		{"tcp", "10.20.1.1:22", false},
		{"tcp", "no-port", false},
	} {
		if got := rules.take(tc.network, tc.address); got != tc.want {
			t.Errorf("take(%s, %s) = %v, want %v", tc.network, tc.address, got, tc.want)
		}
	}

	list, err := rawRules{RedirectNets: json.RawMessage(`[{"domains": ["a.test"]}, {"domains": ["b.test"]}]`)}.parse()
	if err != nil || !list.take("tcp", "b.test:443") {
		t.Errorf("redirect_nets array: err = %v, want b.test taken", err)
	}

	for _, malformed := range []string{
		`{"pa_apps": ["a.test"]}`,
		`[{"ips": ["not-an-ip"]}]`,
		`[{"domains": [{"list": ["a.test"], "tcp_ports": ["http"]}]}]`,
	} {
		if _, err := (rawRules{RedirectNets: json.RawMessage(malformed)}).parse(); err == nil {
			t.Errorf("parse(%s) succeeded, want error", malformed)
		}
	}
}
