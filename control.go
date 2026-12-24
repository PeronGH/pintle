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
	Server  string
	SNI     string
	Region  string
	Cluster string
}

// ConnGroup describes a PA connector group returned by /api/agent/v1/configs/pa_v3.
type ConnGroup struct {
	GroupID string `json:"group_id"`
	Name    string `json:"name"`
	Region  string `json:"region"`
	Type    string `json:"type"`
}

// lineConfig is what the control plane returns for one tunnel line.
type lineConfig struct {
	POPs       []POP
	ConnGroups []ConnGroup // pa only
	Rules      any         // routing rules as the control plane sent them
}

var tunnelLines = []string{"ia", "ga", "pa"}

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

func (c *controlClient) fetchLine(ctx context.Context, line string) (lineConfig, error) {
	switch line {
	case "ia":
		return c.fetchIA(ctx)
	case "ga":
		return c.fetchGA(ctx)
	default:
		return c.fetchPA(ctx)
	}
}

// fetchLines returns the configs that could be fetched along with any errors.
func (c *controlClient) fetchLines(ctx context.Context, lines []string) (map[string]lineConfig, error) {
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		configs = make(map[string]lineConfig, len(lines))
		errs    []error
	)
	for _, line := range lines {
		wg.Go(func() {
			cfg, err := c.fetchLine(ctx, line)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			configs[line] = cfg
		})
	}
	wg.Wait()
	return configs, errors.Join(errs...)
}

func (c *controlClient) fetchIA(ctx context.Context) (lineConfig, error) {
	type rules struct {
		RedirectNets json.RawMessage `json:"redirect_nets,omitempty"`
		IgnoreNets   json.RawMessage `json:"ignore_nets,omitempty"`
	}
	type config struct {
		L1ProxyServers []struct {
			Host string `json:"host"`
		} `json:"l1_proxy_servers"`
		rules
	}
	cfg, err := callAPI[config](ctx, c, http.MethodGet, "/api/agent/v1/configs/ia", nil)
	if err != nil {
		return lineConfig{}, err
	}
	out := lineConfig{Rules: cfg.rules}
	for _, s := range cfg.L1ProxyServers {
		if h := strings.TrimSpace(s.Host); h != "" {
			out.POPs = append(out.POPs, POP{Server: h})
		}
	}
	return out, nil
}

func (c *controlClient) fetchGA(ctx context.Context) (lineConfig, error) {
	type gaCluster struct {
		Priority int `json:"priority"`
		POPs     []struct {
			Server string `json:"server"`
			SNI    string `json:"sni"`
			Region string `json:"region"`
		} `json:"pops"`
	}
	type rules struct {
		GlobalAccelerateConfig json.RawMessage `json:"global_accelerate_config,omitempty"`
		ACCApps                json.RawMessage `json:"acc_apps,omitempty"`
		BypassApps             json.RawMessage `json:"bypass_apps,omitempty"`
		BlockApps              json.RawMessage `json:"block_apps,omitempty"`
	}
	type config struct {
		GAClusters []gaCluster `json:"ga_clusters"`
		rules
	}
	cfg, err := callAPI[config](ctx, c, http.MethodGet, "/api/agent/v1/configs/ia_ga_config", nil)
	if err != nil {
		return lineConfig{}, err
	}
	slices.SortStableFunc(cfg.GAClusters, func(a, b gaCluster) int {
		return cmp.Compare(b.Priority, a.Priority)
	})
	out := lineConfig{Rules: cfg.rules}
	for _, cl := range cfg.GAClusters {
		for _, p := range cl.POPs {
			if h := strings.TrimSpace(p.Server); h != "" {
				out.POPs = append(out.POPs, POP{
					Server: h,
					SNI:    strings.TrimSpace(p.SNI),
					Region: strings.TrimSpace(p.Region),
				})
			}
		}
	}
	return out, nil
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

func (c *controlClient) fetchPA(ctx context.Context) (lineConfig, error) {
	type rules struct {
		RedirectNets json.RawMessage `json:"redirect_nets,omitempty"`
		IgnoreNets   json.RawMessage `json:"ignore_nets,omitempty"`
	}
	type config struct {
		DefaultConfig struct {
			POPClusters []popCluster `json:"pop_clusters"`
			ConnGroups  []ConnGroup  `json:"conn_groups"`
			rules
		} `json:"default_config"`
	}
	resp, err := callAPI[config](ctx, c, http.MethodPost, "/api/agent/v1/configs/pa_v3", nil)
	if err != nil {
		return lineConfig{}, err
	}
	cfg := resp.DefaultConfig
	slices.SortStableFunc(cfg.POPClusters, func(a, b popCluster) int {
		return cmp.Compare(b.Priority, a.Priority)
	})
	out := lineConfig{ConnGroups: cfg.ConnGroups, Rules: cfg.rules}
	for _, cl := range cfg.POPClusters {
		for _, s := range cl.Servers {
			if h := strings.TrimSpace(s.Host); h != "" {
				out.POPs = append(out.POPs, POP{
					Server:  h,
					SNI:     strings.TrimSpace(s.SNI),
					Region:  strings.TrimSpace(s.Region),
					Cluster: strings.TrimSpace(cl.Name),
				})
			}
		}
	}
	return out, nil
}

// connGroupsExtraInfo encodes the extra_info payload selecting the comma-separated
// PA connection group names or IDs in requested.
func connGroupsExtraInfo(requested string, available []ConnGroup) (json.RawMessage, error) {
	if requested == "" {
		return nil, nil
	}
	var ids []string
	for req := range strings.SplitSeq(requested, ",") {
		i := slices.IndexFunc(available, func(g ConnGroup) bool { return g.GroupID == req || g.Name == req })
		if i < 0 {
			names := make([]string, len(available))
			for i, g := range available {
				names[i] = g.Name
			}
			return nil, fmt.Errorf("unknown PA connection group %q (available: %s)", req, strings.Join(names, ", "))
		}
		if id := available[i].GroupID; !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return json.Marshal(map[string]any{
		"bypass_adv_policy": false,
		"pa_conn_groups":    ids,
		"acc_conn_groups":   []string{},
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
