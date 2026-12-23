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
	"sync/atomic"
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

func (c *controlClient) fetchIAPOPs(ctx context.Context) ([]POP, error) {
	type config struct {
		L1ProxyServers []struct {
			Host string `json:"host"`
		} `json:"l1_proxy_servers"`
	}
	cfg, err := callAPI[config](ctx, c, http.MethodGet, "/api/agent/v1/configs/ia", nil)
	if err != nil {
		return nil, err
	}
	var pops []POP
	for _, s := range cfg.L1ProxyServers {
		if h := strings.TrimSpace(s.Host); h != "" {
			pops = append(pops, POP{Server: h})
		}
	}
	return pops, nil
}

func (c *controlClient) fetchIAGAPOPs(ctx context.Context) ([]POP, error) {
	type gaCluster struct {
		Priority int `json:"priority"`
		POPs     []struct {
			Server string `json:"server"`
			SNI    string `json:"sni"`
			Region string `json:"region"`
		} `json:"pops"`
	}
	type config struct {
		GAClusters []gaCluster `json:"ga_clusters"`
	}
	cfg, err := callAPI[config](ctx, c, http.MethodGet, "/api/agent/v1/configs/ia_ga_config", nil)
	if err != nil {
		return nil, err
	}
	clusters := cfg.GAClusters
	slices.SortStableFunc(clusters, func(a, b gaCluster) int {
		return cmp.Compare(b.Priority, a.Priority)
	})
	var pops []POP
	for _, cl := range clusters {
		for _, p := range cl.POPs {
			if h := strings.TrimSpace(p.Server); h != "" {
				pops = append(pops, POP{
					Server:   h,
					SNI:      strings.TrimSpace(p.SNI),
					Region:   strings.TrimSpace(p.Region),
					Priority: cl.Priority,
				})
			}
		}
	}
	return pops, nil
}

func mergePOPs(base, extra []POP) []POP {
	out := slices.Clone(base)
	index := make(map[string]int, len(out))
	for i, p := range out {
		index[strings.TrimRight(p.Server, "/")] = i
	}
	for _, p := range extra {
		key := strings.TrimRight(p.Server, "/")
		if i, ok := index[key]; ok {
			out[i].SNI = cmp.Or(out[i].SNI, p.SNI)
			out[i].Region = cmp.Or(out[i].Region, p.Region)
			out[i].Cluster = cmp.Or(out[i].Cluster, p.Cluster)
			out[i].Priority = cmp.Or(out[i].Priority, p.Priority)
			continue
		}
		index[key] = len(out)
		out = append(out, p)
	}
	return out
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

func (c *controlClient) fetchIAAndGAPOPs(ctx context.Context) ([]POP, error) {
	var (
		ia, iaga       []POP
		iaErr, iagaErr error
		wg             sync.WaitGroup
	)
	wg.Go(func() { ia, iaErr = c.fetchIAPOPs(ctx) })
	wg.Go(func() { iaga, iagaErr = c.fetchIAGAPOPs(ctx) })
	wg.Wait()
	switch {
	case iaErr == nil && iagaErr == nil:
		return mergePOPs(ia, iaga), nil
	case iaErr == nil:
		return ia, nil
	case iagaErr == nil:
		return iaga, nil
	default:
		return nil, errors.Join(iaErr, iagaErr)
	}
}

func (c *controlClient) fetchPAPOPs(ctx context.Context) ([]POP, error) {
	type config struct {
		DefaultConfig struct {
			POPClusters []popCluster `json:"pop_clusters"`
		} `json:"default_config"`
	}
	cfg, err := callAPI[config](ctx, c, http.MethodPost, "/api/agent/v1/configs/pa_v3", nil)
	if err != nil {
		return nil, err
	}
	clusters := cfg.DefaultConfig.POPClusters
	slices.SortStableFunc(clusters, func(a, b popCluster) int {
		return cmp.Compare(b.Priority, a.Priority)
	})
	var pops []POP
	for _, cl := range clusters {
		for _, s := range cl.Servers {
			if h := strings.TrimSpace(s.Host); h != "" {
				pops = append(pops, POP{
					Server:   h,
					SNI:      strings.TrimSpace(s.SNI),
					Region:   strings.TrimSpace(s.Region),
					Cluster:  strings.TrimSpace(cl.Name),
					Priority: cl.Priority,
				})
			}
		}
	}
	return pops, nil
}

func (c *controlClient) fetchPOPs(ctx context.Context, line string) ([]POP, error) {
	switch line {
	case "ia", "ga":
		return c.fetchIAAndGAPOPs(ctx)
	case "pa":
		return c.fetchPAPOPs(ctx)
	default:
		return nil, fmt.Errorf("unsupported line %q (expected ia, ga, or pa)", line)
	}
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
		return POP{}, fmt.Errorf("no %s POP servers returned by control plane (specify --server)", line)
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

// reuseFirstConn returns a dial function that hands out first on the initial
// dial and delegates subsequent reconnects to fallback.
func reuseFirstConn(first net.Conn, fallback func(context.Context, string, string) (net.Conn, error)) (dial func(context.Context, string, string) (net.Conn, error), cleanup func()) {
	var pending atomic.Pointer[net.Conn]
	pending.Store(&first)
	dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if c := pending.Swap(nil); c != nil {
			return *c, nil
		}
		return fallback(ctx, network, addr)
	}
	cleanup = func() {
		if c := pending.Swap(nil); c != nil {
			_ = (*c).Close()
		}
	}
	return dial, cleanup
}
