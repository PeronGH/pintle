package main

import (
	"slices"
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
		"[::1]:18081=pa:us,sg-egress@https://203.0.113.20:2117/db.internal:5432",
	})
	if err != nil {
		t.Fatalf("parseListenSpecs: %v", err)
	}
	want := []listenSpec{
		{Listen: "127.0.0.1:1080", Target: tunnelTarget{Line: "ga"}},
		{Listen: "0.0.0.0:1081", Target: tunnelTarget{Line: "ga", Server: "https://198.51.100.10:2115"}},
		{Listen: ":1082", Target: tunnelTarget{Line: "ga", Server: "https://198.51.100.10:2115"}},
		{Listen: "127.0.0.1:1083", Target: tunnelTarget{Line: "pa", Groups: "us"}},
		{Listen: "system", Target: tunnelTarget{Line: "ga"}},
		{Listen: "127.0.0.1:18080", Target: tunnelTarget{Line: "pa"}, Remote: "app.internal:443"},
		{Listen: "[::1]:18081", Target: tunnelTarget{Line: "pa", Groups: "us,sg-egress", Server: "https://203.0.113.20:2117"}, Remote: "db.internal:5432"},
	}
	if !slices.Equal(specs, want) {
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
