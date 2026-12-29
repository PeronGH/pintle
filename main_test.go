package main

import (
	"reflect"
	"testing"
)

func TestParseListenSpecs(t *testing.T) {
	specs, err := parseListenSpecs([]string{
		"1080=ga",
		"0.0.0.0:1081=ga@198.51.100.10:2115",
		":1082=ga@https://198.51.100.10:2115",
		"1083=pa:us",
		"system=ga",
		"18080=pa/app.internal:443",
		"1084=pa:us@https://203.0.113.20:2117+ga@https://198.51.100.10:2115+direct",
		"1085=pa@https://203.0.113.20:2117+direct/app.internal:443",
		"[::1]:18081=pa:us,sg-egress@https://203.0.113.20:2117/db.internal:5432",
	})
	if err != nil {
		t.Fatalf("parseListenSpecs: %v", err)
	}
	want := []listenSpec{
		{Listen: "127.0.0.1:1080", Targets: targetChain{{Line: "ga"}}},
		{Listen: "0.0.0.0:1081", Targets: targetChain{{Line: "ga", Server: "https://198.51.100.10:2115"}}},
		{Listen: ":1082", Targets: targetChain{{Line: "ga", Server: "https://198.51.100.10:2115"}}},
		{Listen: "127.0.0.1:1083", Targets: targetChain{{Line: "pa", Groups: "us"}}},
		{Listen: "system", Targets: targetChain{{Line: "ga"}}},
		{Listen: "127.0.0.1:18080", Targets: targetChain{{Line: "pa"}}, Remote: "app.internal:443"},
		{Listen: "127.0.0.1:1084", Targets: targetChain{
			{Line: "pa", Groups: "us", Server: "https://203.0.113.20:2117"},
			{Line: "ga", Server: "https://198.51.100.10:2115"},
			{Line: "direct"},
		}},
		{Listen: "127.0.0.1:1085", Targets: targetChain{{Line: "pa", Server: "https://203.0.113.20:2117"}, {Line: "direct"}}, Remote: "app.internal:443"},
		{Listen: "[::1]:18081", Targets: targetChain{{Line: "pa", Groups: "us,sg-egress", Server: "https://203.0.113.20:2117"}}, Remote: "db.internal:5432"},
	}
	if !reflect.DeepEqual(specs, want) {
		t.Errorf("specs = %+v, want %+v", specs, want)
	}

	invalid := [][]string{
		{"ga"},
		{"=ga"},
		{"99999=ga"},
		{"1080=unknown"},
		{"1080=ga@"},
		{"1080=ga:us"},
		{"1080=ia:us"},
		{"1080=pa:"},
		{"1080=pa:us,"},
		{"1080=pa/"},
		{"1080=pa+"},
		{"1080=direct+pa"},
		{"1080=pa/no-port"},
		{"1080=ga", "127.0.0.1:1080=pa"},
		{"system=pa/app.internal:443"},
		{"system=ga", "system=pa"},
	}
	for _, tc := range invalid {
		if _, err := parseListenSpecs(tc); err == nil {
			t.Errorf("parseListenSpecs(%v) succeeded, want error", tc)
		}
	}
}
