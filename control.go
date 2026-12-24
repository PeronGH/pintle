package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// POP describes a single Yunshu tunnel endpoint returned by the control plane.
type POP struct {
	Server   string
	SNI      string
	Region   string
	Cluster  string
	Priority int
}

// ConnGroup describes a PA connector group returned by /api/agent/v1/configs/pa_v3.
type ConnGroup struct {
	GroupID string `json:"group_id"`
	Name    string `json:"name"`
	Region  string `json:"region"`
	Type    string `json:"type"`
	Usage   int    `json:"usage"`
}

// AppRule describes a domain or IP/CIDR rule with optional port ranges.
type AppRule struct {
	List     []string `json:"list"`
	TCPPorts []string `json:"tcp_ports,omitempty"`
	UDPPorts []string `json:"udp_ports,omitempty"`
}

// AppRuleSet groups domain and IP/CIDR rules for an application policy bucket.
type AppRuleSet struct {
	Domains []AppRule `json:"domains,omitempty"`
	IPs     []AppRule `json:"ips,omitempty"`
}

// NetList holds plain domain and IP/CIDR lists (e.g. ignore_nets).
type NetList struct {
	Domains []string `json:"domains,omitempty"`
	IPs     []string `json:"ips,omitempty"`
}

// PARules holds Private Access routing and bypass rules.
type PARules struct {
	PAApps     AppRuleSet `json:"pa_apps,omitempty"`
	ACCApps    AppRuleSet `json:"acc_apps,omitempty"`
	IgnoreNets NetList    `json:"ignore_nets,omitempty"`
}

// IARules holds Internet Access routing and bypass rules.
type IARules struct {
	Domains    []string `json:"domains,omitempty"`
	IgnoreNets NetList  `json:"ignore_nets,omitempty"`
}

// GARules holds Global Accelerate routing, bypass, and block rules.
type GARules struct {
	DrainageLocation []string   `json:"drainage_location,omitempty"`
	ACCApps          AppRuleSet `json:"acc_apps,omitempty"`
	BypassApps       AppRuleSet `json:"bypass_apps,omitempty"`
	BlockApps        AppRuleSet `json:"block_apps,omitempty"`
}

// RoutingRules is the combined output of the rules subcommand.
type RoutingRules struct {
	PA *PARules `json:"pa,omitempty"`
	IA *IARules `json:"ia,omitempty"`
	GA *GARules `json:"ga,omitempty"`
}

type iaConfig struct {
	POPs  []POP
	Rules IARules
}

type gaConfig struct {
	POPs  []POP
	Rules GARules
}

type paConfig struct {
	POPs       []POP
	ConnGroups []ConnGroup
	Rules      PARules
}

const (
	yunshuAppVersion    = "2.3.10.104"
	yunshuPluginVersion = "2.3.10.104"
	defaultPOPSNI       = "sp.eagleyun.cn"
	tokenPollInterval   = time.Second
	tokenPendingCode    = -102
)

type controlClient struct {
	baseURL  string
	deviceID string
	token    string
	http     http.Client
}

func newControlClient(server, deviceID, token string) (*controlClient, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(server), "/")
	if baseURL == "" {
		return nil, errors.New("control server is required")
	}
	if !strings.Contains(baseURL, "://") {
		baseURL = "https://" + baseURL
	}
	if u, err := url.Parse(baseURL); err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid control server %q", server)
	}
	return &controlClient{
		baseURL:  baseURL,
		deviceID: deviceID,
		token:    token,
		http:     http.Client{Timeout: 30 * time.Second},
	}, nil
}

type envelope[T any] struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Detail  string `json:"detail"`
	Data    T      `json:"data"`
}

type apiError struct {
	path    string
	code    int
	message string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("%s failed (code=%d): %s", e.path, e.code, e.message)
}

// callAPI returns the data of a successful control-plane response. POST requests
// carry an empty JSON object, the only body the used endpoints need.
func callAPI[T any](ctx context.Context, c *controlClient, method, path string, query url.Values) (T, error) {
	var env envelope[T]
	endpoint := c.baseURL + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader("{}")
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return env.Data, err
	}
	req.Header.Set("Accept-Language", "zh-CN")
	req.Header.Set("OsType", "linux")
	req.Header.Set("AppVersion", yunshuAppVersion)
	req.Header.Set("DevSN", c.deviceID)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Cookie", fmt.Sprintf("__Host-brizoo-token=%s;devSerialId=%s;osType=linux", c.token, c.deviceID))
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return env.Data, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return env.Data, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return env.Data, fmt.Errorf("%s: HTTP %d: %s", path, resp.StatusCode, bytes.TrimSpace(raw))
	}
	// Failures may carry data of another type, so the code takes precedence over decode errors.
	decodeErr := json.Unmarshal(raw, &env)
	if env.Code != 0 && env.Code != 200 {
		return env.Data, &apiError{path, env.Code, strings.TrimSpace(env.Message + " " + env.Detail)}
	}
	if decodeErr != nil {
		return env.Data, fmt.Errorf("%s: decode JSON: %w", path, decodeErr)
	}
	return env.Data, nil
}

type corpMetadata struct {
	AuthURL        string `json:"authUrl"`
	IdenSourceList []struct {
		SourceID string `json:"source_id"`
		AuthName string `json:"auth_name"`
	} `json:"idenSourceList"`
}

func (c *controlClient) fetchCorpMetadata(ctx context.Context, corpCode, linuxState, sourceID string) (corpMetadata, error) {
	q := url.Values{
		"corp_code":       {corpCode},
		"osType":          {"linux"},
		"linux_device_id": {c.deviceID},
		"linux_state":     {linuxState},
		"app_version":     {yunshuAppVersion},
		"plugin_version":  {yunshuPluginVersion},
	}
	if sourceID != "" {
		q.Set("source_id", sourceID)
	}
	return callAPI[corpMetadata](ctx, c, http.MethodGet, "/innerApi/v1/spa/authServer/corpMetadata", q)
}

func (c *controlClient) pollLinuxToken(ctx context.Context, linuxState string) (string, error) {
	q := url.Values{
		"linux_state":    {linuxState},
		"app_version":    {yunshuAppVersion},
		"plugin_version": {yunshuPluginVersion},
	}
	ticker := time.NewTicker(tokenPollInterval)
	defer ticker.Stop()

	for {
		token, err := callAPI[string](ctx, c, http.MethodGet, "/innerApi/v1/spa/authServer/linux/token", q)
		if token = strings.TrimSpace(token); err == nil && token != "" {
			return token, nil
		}
		if apiErr, ok := errors.AsType[*apiError](err); ok && apiErr.code != tokenPendingCode {
			return "", err
		}

		select {
		case <-ctx.Done():
			return "", fmt.Errorf("login timed out or canceled: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func (c *controlClient) fetchUserAttr(ctx context.Context) (json.RawMessage, error) {
	attr, err := callAPI[json.RawMessage](ctx, c, http.MethodPost, "/api/agent/v1/attributes", nil)
	if string(attr) == "null" {
		attr = nil
	}
	return attr, err
}

func (c *controlClient) fetchIAConfig(ctx context.Context) (iaConfig, error) {
	type config struct {
		L1ProxyServers []struct {
			Host string `json:"host"`
		} `json:"l1_proxy_servers"`
		RedirectNets []struct {
			Domains []string `json:"domains"`
		} `json:"redirect_nets"`
		IgnoreNets NetList `json:"ignore_nets"`
	}
	cfg, err := callAPI[config](ctx, c, http.MethodGet, "/api/agent/v1/configs/ia", nil)
	if err != nil {
		return iaConfig{}, err
	}
	var out iaConfig
	for _, s := range cfg.L1ProxyServers {
		if h := strings.TrimSpace(s.Host); h != "" {
			out.POPs = append(out.POPs, POP{Server: h})
		}
	}
	for _, net := range cfg.RedirectNets {
		out.Rules.Domains = append(out.Rules.Domains, net.Domains...)
	}
	out.Rules.IgnoreNets = cfg.IgnoreNets
	return out, nil
}

func (c *controlClient) fetchIAPOPs(ctx context.Context) ([]POP, error) {
	cfg, err := c.fetchIAConfig(ctx)
	return cfg.POPs, err
}

func (c *controlClient) fetchGAConfig(ctx context.Context) (gaConfig, error) {
	type gaCluster struct {
		Priority int `json:"priority"`
		POPs     []struct {
			Server string `json:"server"`
			SNI    string `json:"sni"`
			Region string `json:"region"`
		} `json:"pops"`
	}
	type config struct {
		GlobalAccelerateConfig struct {
			DrainageLocation []string `json:"drainage_location"`
		} `json:"global_accelerate_config"`
		GAClusters []gaCluster `json:"ga_clusters"`
		ACCApps    AppRuleSet  `json:"acc_apps"`
		BypassApps AppRuleSet  `json:"bypass_apps"`
		BlockApps  AppRuleSet  `json:"block_apps"`
	}
	cfg, err := callAPI[config](ctx, c, http.MethodGet, "/api/agent/v1/configs/ia_ga_config", nil)
	if err != nil {
		return gaConfig{}, err
	}
	clusters := cfg.GAClusters
	slices.SortStableFunc(clusters, func(a, b gaCluster) int {
		return cmp.Compare(b.Priority, a.Priority)
	})
	var out gaConfig
	for _, cl := range clusters {
		for _, p := range cl.POPs {
			if h := strings.TrimSpace(p.Server); h != "" {
				out.POPs = append(out.POPs, POP{
					Server:   h,
					SNI:      strings.TrimSpace(p.SNI),
					Region:   strings.TrimSpace(p.Region),
					Priority: cl.Priority,
				})
			}
		}
	}
	out.Rules = GARules{
		DrainageLocation: cfg.GlobalAccelerateConfig.DrainageLocation,
		ACCApps:          cfg.ACCApps,
		BypassApps:       cfg.BypassApps,
		BlockApps:        cfg.BlockApps,
	}
	return out, nil
}

func (c *controlClient) fetchGAPOPs(ctx context.Context) ([]POP, error) {
	cfg, err := c.fetchGAConfig(ctx)
	return cfg.POPs, err
}

type popCluster struct {
	Name     string `json:"name"`
	Priority int    `json:"priority"`
	Servers  []struct {
		Host   string `json:"host"`
		SNI    string `json:"sni"`
		Region string `json:"region"`
	} `json:"servers"`
}

func (c *controlClient) fetchPAConfig(ctx context.Context) (paConfig, error) {
	type config struct {
		DefaultConfig struct {
			POPClusters  []popCluster `json:"pop_clusters"`
			ConnGroups   []ConnGroup  `json:"conn_groups"`
			RedirectNets struct {
				PAApps  AppRuleSet `json:"pa_apps"`
				ACCApps AppRuleSet `json:"acc_apps"`
			} `json:"redirect_nets"`
			IgnoreNets NetList `json:"ignore_nets"`
		} `json:"default_config"`
	}
	cfg, err := callAPI[config](ctx, c, http.MethodPost, "/api/agent/v1/configs/pa_v3", nil)
	if err != nil {
		return paConfig{}, err
	}
	dc := cfg.DefaultConfig
	clusters := dc.POPClusters
	slices.SortStableFunc(clusters, func(a, b popCluster) int {
		return cmp.Compare(b.Priority, a.Priority)
	})
	var out paConfig
	for _, cl := range clusters {
		for _, s := range cl.Servers {
			if h := strings.TrimSpace(s.Host); h != "" {
				out.POPs = append(out.POPs, POP{
					Server:   h,
					SNI:      strings.TrimSpace(s.SNI),
					Region:   strings.TrimSpace(s.Region),
					Cluster:  strings.TrimSpace(cl.Name),
					Priority: cl.Priority,
				})
			}
		}
	}
	out.ConnGroups = dc.ConnGroups
	out.Rules = PARules{
		PAApps:     dc.RedirectNets.PAApps,
		ACCApps:    dc.RedirectNets.ACCApps,
		IgnoreNets: dc.IgnoreNets,
	}
	return out, nil
}

func (c *controlClient) fetchPAPOPs(ctx context.Context) ([]POP, error) {
	cfg, err := c.fetchPAConfig(ctx)
	return cfg.POPs, err
}

func (c *controlClient) popFetcher(line string) func(context.Context) ([]POP, error) {
	switch line {
	case "ia":
		return c.fetchIAPOPs
	case "ga":
		return c.fetchGAPOPs
	default:
		return c.fetchPAPOPs
	}
}

func (c *controlClient) fetchRoutingRules(ctx context.Context, line string) (*RoutingRules, error) {
	var (
		out            RoutingRules
		iaErr, gaErr   error
		paErr          error
		wg             sync.WaitGroup
		wantPA, wantIA = line == "" || line == "pa", line == "" || line == "ia"
		wantGA         = line == "" || line == "ga"
	)
	if wantPA {
		wg.Go(func() {
			var cfg paConfig
			if cfg, paErr = c.fetchPAConfig(ctx); paErr == nil {
				out.PA = &cfg.Rules
			}
		})
	}
	if wantIA {
		wg.Go(func() {
			var cfg iaConfig
			if cfg, iaErr = c.fetchIAConfig(ctx); iaErr == nil {
				out.IA = &cfg.Rules
			}
		})
	}
	if wantGA {
		wg.Go(func() {
			var cfg gaConfig
			if cfg, gaErr = c.fetchGAConfig(ctx); gaErr == nil {
				out.GA = &cfg.Rules
			}
		})
	}
	wg.Wait()
	if err := errors.Join(paErr, iaErr, gaErr); err != nil {
		return nil, err
	}
	return &out, nil
}

// resolveConnGroups resolves requested PA connection group names or IDs against
// the control plane's conn_groups list and encodes the extra_info JSON payload.
func resolveConnGroups(requested []string, available []ConnGroup) (json.RawMessage, error) {
	if len(requested) == 0 {
		return nil, nil
	}
	ids := make([]string, 0, len(requested))
	seen := make(map[string]struct{}, len(requested))
	for _, req := range requested {
		var matched string
		for _, g := range available {
			if g.GroupID == req || g.Name == req {
				matched = g.GroupID
				break
			}
		}
		if matched == "" {
			names := make([]string, 0, len(available))
			for _, g := range available {
				names = append(names, g.Name)
			}
			return nil, fmt.Errorf("unknown PA connection group %q (available: %s)", req, strings.Join(names, ", "))
		}
		if _, dup := seen[matched]; !dup {
			seen[matched] = struct{}{}
			ids = append(ids, matched)
		}
	}
	return json.Marshal(struct {
		BypassAdvPolicy bool     `json:"bypass_adv_policy"`
		PAConnGroups    []string `json:"pa_conn_groups"`
		ACCConnGroups   []string `json:"acc_conn_groups"`
	}{
		PAConnGroups:  ids,
		ACCConnGroups: []string{},
	})
}

func selectPOP(pops []POP, line, override string) (POP, error) {
	override = strings.TrimSpace(override)
	if override != "" {
		norm := strings.TrimRight(override, "/")
		for _, p := range pops {
			if strings.TrimRight(p.Server, "/") == norm {
				return p, nil
			}
			if u, err := url.Parse(p.Server); err == nil && u.Host == norm {
				return p, nil
			}
		}
		if !strings.Contains(override, "://") {
			override = "https://" + override
		}
		return POP{Server: override}, nil
	}
	if len(pops) == 0 {
		return POP{}, fmt.Errorf("no %s POP servers returned by control plane (specify @<server>)", line)
	}
	return pops[0], nil
}

func popDialAddr(server string) (string, error) {
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	u, err := url.Parse(server)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid POP server %q", server)
	}
	if u.Port() != "" {
		return u.Host, nil
	}
	port := "443"
	if u.Scheme == "http" || u.Scheme == "ws" {
		port = "80"
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

func popTLSConfig(pop POP) *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         cmp.Or(pop.SNI, defaultPOPSNI),
	}
}

// racePOPs dials all candidate POPs concurrently over TLS and returns the
// first POP whose TLS handshake succeeds along with that connection.
func racePOPs(ctx context.Context, pops []POP) (POP, net.Conn, error) {
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		pop  POP
		conn net.Conn
		err  error
	}
	ch := make(chan result, len(pops))
	base := &net.Dialer{Timeout: dialTimeout}
	for _, p := range pops {
		go func(pop POP) {
			addr, err := popDialAddr(pop.Server)
			if err != nil {
				ch <- result{pop: pop, err: err}
				return
			}
			d := tls.Dialer{NetDialer: base, Config: popTLSConfig(pop)}
			conn, err := d.DialContext(raceCtx, "tcp", addr)
			ch <- result{pop: pop, conn: conn, err: err}
		}(p)
	}

	var errs []error
	for i := range pops {
		res := <-ch
		if res.err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", res.pop.Server, res.err))
			continue
		}
		cancel()
		if remaining := len(pops) - 1 - i; remaining > 0 {
			go func() {
				for range remaining {
					if extra := <-ch; extra.conn != nil {
						_ = extra.conn.Close()
					}
				}
			}()
		}
		return res.pop, res.conn, nil
	}
	return POP{}, nil, errors.Join(errs...)
}
