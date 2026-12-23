package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	yunshuAppVersion    = "2.3.10.104"
	yunshuPluginVersion = "2.3.10.104"
	tokenPollInterval   = time.Second
	tokenPendingCode    = -102
)

type loginOptions struct {
	ControlServer string
	CorpCode      string
	DeviceID      string
	SourceID      string
	Timeout       time.Duration
	PollInterval  time.Duration
	NoBrowser     bool
	Out           io.Writer
	ErrOut        io.Writer
	HTTPClient    *http.Client
}

type controlClient struct {
	baseURL  string
	deviceID string
	token    string
	http     *http.Client
}

type corpMetadataResp struct {
	Code    int              `json:"code"`
	Success bool             `json:"success"`
	Message string           `json:"message"`
	Detail  string           `json:"detail"`
	Data    corpMetadataData `json:"data"`
}

type corpMetadataData struct {
	AuthURL        string       `json:"authUrl"`
	CorpCode       string       `json:"corpCode"`
	SPDomain       string       `json:"spDomain"`
	IdenSourceList []idenSource `json:"idenSourceList"`
}

type idenSource struct {
	SourceID string `json:"source_id"`
	AuthType string `json:"auth_type"`
	AuthName string `json:"auth_name"`
}

type linuxTokenResp struct {
	Code    int    `json:"code"`
	Success bool   `json:"success"`
	Message string `json:"message"`
	Detail  string `json:"detail"`
	Data    string `json:"data"`
}

type agentEnvelope struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

type iaConfigData struct {
	L1ProxyServers []struct {
		Host string `json:"host"`
	} `json:"l1_proxy_servers"`
}

type paV3ConfigData struct {
	DefaultConfig struct {
		POPClusters []struct {
			Name     string `json:"name"`
			Priority int    `json:"priority"`
			Servers  []struct {
				Host   string `json:"host"`
				SNI    string `json:"sni"`
				Region string `json:"region"`
			} `json:"servers"`
		} `json:"pop_clusters"`
		ConnGroups []ConnGroup `json:"conn_groups"`
	} `json:"default_config"`
}

func runLoginFlow(ctx context.Context, opts loginOptions) (*State, error) {
	controlServer, err := normalizeControlServer(opts.ControlServer)
	if err != nil {
		return nil, err
	}
	corpCode := strings.TrimSpace(opts.CorpCode)
	if corpCode == "" {
		return nil, errors.New("corp code is required")
	}
	deviceID := strings.TrimSpace(opts.DeviceID)
	if deviceID == "" {
		deviceID, err = newUUIDv4()
		if err != nil {
			return nil, err
		}
	}
	linuxState, err := newUUIDv4()
	if err != nil {
		return nil, err
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	cc := &controlClient{
		baseURL:  controlServer,
		deviceID: deviceID,
		http:     httpClient,
	}

	sourceID := strings.TrimSpace(opts.SourceID)
	meta, err := cc.fetchCorpMetadata(ctx, corpCode, linuxState, sourceID)
	if err != nil {
		return nil, err
	}

	authURL := meta.AuthURL
	if sourceID == "" && len(meta.IdenSourceList) > 0 {
		if len(meta.IdenSourceList) > 1 {
			var choices []string
			for _, src := range meta.IdenSourceList {
				choices = append(choices, fmt.Sprintf("%s (%s)", src.SourceID, src.AuthName))
			}
			return nil, fmt.Errorf("multiple identity sources available; pass --source-id with one of: %s", strings.Join(choices, ", "))
		}
		sourceID = strings.TrimSpace(meta.IdenSourceList[0].SourceID)
		meta2, err := cc.fetchCorpMetadata(ctx, corpCode, linuxState, sourceID)
		if err != nil {
			return nil, err
		}
		if meta2.AuthURL != "" {
			authURL = meta2.AuthURL
		}
	}
	if authURL == "" {
		return nil, errors.New("control plane did not return an SSO authUrl")
	}

	out := opts.Out
	if out == nil {
		out = os.Stdout
	}
	errOut := opts.ErrOut
	if errOut == nil {
		errOut = os.Stderr
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = tokenPollInterval
	}

	fmt.Fprintf(out, "Open this URL in your browser to complete login (timeout %s):\n  %s\n", timeout, authURL)
	if !opts.NoBrowser {
		openBrowser(authURL)
	}
	fmt.Fprintln(out, "Waiting for authentication...")

	pollCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	token, err := cc.pollLinuxToken(pollCtx, linuxState, pollInterval)
	if err != nil {
		return nil, err
	}
	cc.token = token

	state := &State{
		ControlServer: controlServer,
		CorpCode:      corpCode,
		SourceID:      sourceID,
		DeviceID:      deviceID,
		Token:         token,
		UpdatedAt:     time.Now().UTC(),
	}
	_, _ = cc.syncState(ctx, state, errOut)

	return state, nil
}

// syncState fetches user_attr, IA POPs, and PA POPs/conn_groups into state,
// preserving existing fields on partial failure. It returns the number of
// sections updated and any errors encountered.
func (c *controlClient) syncState(ctx context.Context, state *State, errOut io.Writer) (int, error) {
	if errOut == nil {
		errOut = os.Stderr
	}
	var (
		updated int
		errs    []error
	)
	if attr, err := c.fetchUserAttr(ctx); err != nil {
		fmt.Fprintf(errOut, "warning: fetch user attributes: %v\n", err)
		errs = append(errs, fmt.Errorf("attributes: %w", err))
	} else {
		state.UserAttr = attr
		if state.SourceID == "" {
			if id := extractUserAttrSourceID(attr); id != "" {
				state.SourceID = id
			}
		}
		updated++
	}
	if ia, err := c.fetchIAPOPs(ctx); err != nil {
		fmt.Fprintf(errOut, "warning: fetch IA POPs: %v\n", err)
		errs = append(errs, fmt.Errorf("ia: %w", err))
	} else {
		state.IA = ia
		updated++
	}
	if pa, groups, err := c.fetchPAConfig(ctx); err != nil {
		fmt.Fprintf(errOut, "warning: fetch PA config: %v\n", err)
		errs = append(errs, fmt.Errorf("pa: %w", err))
	} else {
		state.PA = pa
		state.ConnGroups = groups
		updated++
	}
	return updated, errors.Join(errs...)
}

func extractUserAttrSourceID(raw json.RawMessage) string {
	var attr struct {
		IdenSourceID string `json:"iden_source_id"`
	}
	if err := json.Unmarshal(raw, &attr); err != nil {
		return ""
	}
	return strings.TrimSpace(attr.IdenSourceID)
}

func refreshState(ctx context.Context, prev *State, httpClient *http.Client, errOut io.Writer) (*State, error) {
	controlServer, err := normalizeControlServer(prev.ControlServer)
	if err != nil {
		return nil, err
	}
	token := strings.TrimSpace(prev.Token)
	if token == "" {
		return nil, errors.New("state has no token (run \"yunshu login\" first)")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	cc := &controlClient{
		baseURL:  controlServer,
		deviceID: prev.DeviceID,
		token:    token,
		http:     httpClient,
	}

	next := *prev
	next.ControlServer = controlServer
	next.Token = token
	updated, syncErr := cc.syncState(ctx, &next, errOut)
	if updated == 0 {
		return nil, syncErr
	}
	next.preserveFingerprints(prev)
	next.UpdatedAt = time.Now().UTC()
	return &next, nil
}

func (c *controlClient) doJSON(ctx context.Context, method, path string, query url.Values, body []byte, dst any) error {
	endpoint := c.baseURL + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return err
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
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("%s %s: decode JSON: %w", method, path, err)
	}
	return nil
}

func (c *controlClient) fetchCorpMetadata(ctx context.Context, corpCode, linuxState, sourceID string) (*corpMetadataData, error) {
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
	var resp corpMetadataResp
	if err := c.doJSON(ctx, http.MethodGet, "/innerApi/v1/spa/authServer/corpMetadata", q, nil, &resp); err != nil {
		return nil, err
	}
	if resp.Code != 200 {
		return nil, fmt.Errorf("corpMetadata failed (code=%d): %s %s", resp.Code, resp.Message, resp.Detail)
	}
	return &resp.Data, nil
}

func (c *controlClient) pollLinuxToken(ctx context.Context, linuxState string, interval time.Duration) (string, error) {
	q := url.Values{
		"linux_state":    {linuxState},
		"app_version":    {yunshuAppVersion},
		"plugin_version": {yunshuPluginVersion},
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		var resp linuxTokenResp
		err := c.doJSON(ctx, http.MethodGet, "/innerApi/v1/spa/authServer/linux/token", q, nil, &resp)
		if err == nil {
			if resp.Code == 200 && strings.TrimSpace(resp.Data) != "" {
				return strings.TrimSpace(resp.Data), nil
			}
			if resp.Code != tokenPendingCode {
				return "", fmt.Errorf("linux/token failed (code=%d): %s %s", resp.Code, resp.Message, resp.Detail)
			}
		} else if ctx.Err() != nil {
			return "", ctx.Err()
		}

		select {
		case <-ctx.Done():
			return "", fmt.Errorf("login timed out or canceled: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func (c *controlClient) fetchUserAttr(ctx context.Context) (json.RawMessage, error) {
	var env agentEnvelope
	if err := c.doJSON(ctx, http.MethodPost, "/api/agent/v1/attributes", nil, []byte("{}"), &env); err != nil {
		return nil, err
	}
	if env.Code != 0 {
		return nil, fmt.Errorf("attributes failed (code=%d): %s", env.Code, env.Message)
	}
	data := bytes.TrimSpace(env.Data)
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		return nil, nil
	}
	return json.RawMessage(data), nil
}

func (c *controlClient) fetchIAPOPs(ctx context.Context) ([]POP, error) {
	var env agentEnvelope
	if err := c.doJSON(ctx, http.MethodGet, "/api/agent/v1/configs/ia", nil, nil, &env); err != nil {
		return nil, err
	}
	if env.Code != 0 {
		return nil, fmt.Errorf("configs/ia failed (code=%d): %s", env.Code, env.Message)
	}
	var cfg iaConfigData
	if err := json.Unmarshal(env.Data, &cfg); err != nil {
		return nil, err
	}
	pops := make([]POP, 0, len(cfg.L1ProxyServers))
	for _, s := range cfg.L1ProxyServers {
		if h := strings.TrimSpace(s.Host); h != "" {
			pops = append(pops, POP{Server: h})
		}
	}
	return pops, nil
}

func (c *controlClient) fetchPAConfig(ctx context.Context) ([]POP, []ConnGroup, error) {
	var env agentEnvelope
	if err := c.doJSON(ctx, http.MethodPost, "/api/agent/v1/configs/pa_v3", nil, []byte("{}"), &env); err != nil {
		return nil, nil, err
	}
	if env.Code != 0 {
		return nil, nil, fmt.Errorf("configs/pa_v3 failed (code=%d): %s", env.Code, env.Message)
	}
	var cfg paV3ConfigData
	if err := json.Unmarshal(env.Data, &cfg); err != nil {
		return nil, nil, err
	}
	clusters := cfg.DefaultConfig.POPClusters
	sort.SliceStable(clusters, func(i, j int) bool {
		return clusters[i].Priority > clusters[j].Priority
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
	return pops, cfg.DefaultConfig.ConnGroups, nil
}

func openBrowser(rawURL string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", rawURL)
	case "linux":
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return
		}
		cmd = exec.Command("xdg-open", rawURL)
	default:
		return
	}
	_ = cmd.Start()
}
