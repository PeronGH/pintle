package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// NACProfile is the parsed 802.1X wired and Wi-Fi configuration returned by
// /api/agent/v1/nac/get_profile.
type NACProfile struct {
	TerminalID     string          `json:"te_id,omitempty"`
	AccountVersion string          `json:"account_version,omitempty"`
	Wired          *NACAuthProfile `json:"wired,omitempty"`
	WiFi           []NACWiFiEntry  `json:"wifi,omitempty"`
}

// NACAuthProfile contains parsed key=value fields from a NAC profile's user_data.
type NACAuthProfile struct {
	EAP               string            `json:"eap,omitempty"`
	Phase2Auth        string            `json:"phase2_auth,omitempty"`
	AnonymousIdentity string            `json:"anonymous_identity,omitempty"`
	Identity          string            `json:"identity,omitempty"`
	Password          string            `json:"password,omitempty"`
	Config            string            `json:"config,omitempty"`
	Extra             map[string]string `json:"extra,omitempty"`
}

// NACWiFiEntry describes a single 802.1X Wi-Fi network.
type NACWiFiEntry struct {
	SSID   string `json:"ssid"`
	Hidden bool   `json:"hidden"`
	NACAuthProfile
}

type nacProfileResp struct {
	Code    int            `json:"code"`
	Message string         `json:"message"`
	Data    nacProfileData `json:"data"`
}

type nacProfileData struct {
	TerminalID     string `json:"te_id"`
	AccountVersion string `json:"account_version"`
	WireProfile    *struct {
		UserData string `json:"user_data"`
		Config   string `json:"config"`
	} `json:"wire_profile"`
	WiFiProfile []struct {
		SSID     string `json:"ss_id"`
		UserData string `json:"user_data"`
		Config   string `json:"config"`
		IsHidden bool   `json:"is_hidden"`
	} `json:"wifi_profile"`
}

func (c *controlClient) fetchNACProfile(ctx context.Context, accountVersion string) (*NACProfile, error) {
	var q url.Values
	if v := strings.TrimSpace(accountVersion); v != "" {
		q = url.Values{"account_version": {v}}
	}
	var resp nacProfileResp
	if err := c.doJSON(ctx, http.MethodGet, "/api/agent/v1/nac/get_profile", q, nil, &resp); err != nil {
		return nil, err
	}
	if resp.Code != 200 && resp.Code != 0 {
		return nil, fmt.Errorf("nac/get_profile failed (code=%d): %s", resp.Code, resp.Message)
	}

	out := &NACProfile{
		TerminalID:     strings.TrimSpace(resp.Data.TerminalID),
		AccountVersion: strings.TrimSpace(resp.Data.AccountVersion),
	}
	if wp := resp.Data.WireProfile; wp != nil && (strings.TrimSpace(wp.UserData) != "" || strings.TrimSpace(wp.Config) != "") {
		auth, _ := parseNACUserData(wp.UserData)
		auth.Config = strings.TrimSpace(wp.Config)
		out.Wired = &auth
	}
	for _, w := range resp.Data.WiFiProfile {
		auth, userSSID := parseNACUserData(w.UserData)
		auth.Config = strings.TrimSpace(w.Config)
		ssid := strings.TrimSpace(w.SSID)
		if ssid == "" {
			ssid = userSSID
		}
		out.WiFi = append(out.WiFi, NACWiFiEntry{
			SSID:           ssid,
			Hidden:         w.IsHidden,
			NACAuthProfile: auth,
		})
	}
	return out, nil
}

func parseNACUserData(raw string) (NACAuthProfile, string) {
	var (
		auth NACAuthProfile
		ssid string
	)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "eap":
			auth.EAP = v
		case "phase2-auth":
			auth.Phase2Auth = v
		case "anonymous-identity":
			auth.AnonymousIdentity = v
		case "identity":
			auth.Identity = v
		case "password":
			auth.Password = v
		case "ssid":
			ssid = v
		default:
			if auth.Extra == nil {
				auth.Extra = make(map[string]string)
			}
			auth.Extra[k] = v
		}
	}
	return auth, ssid
}
