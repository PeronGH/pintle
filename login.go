package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"uuid"
)

type loginOptions struct {
	ControlServer string
	CorpCode      string
	DeviceID      string
	SourceID      string
	Timeout       time.Duration
	NoBrowser     bool
	Out           io.Writer
	ErrOut        io.Writer
}

func runLoginFlow(ctx context.Context, opts loginOptions) (*State, error) {
	if opts.CorpCode == "" {
		return nil, errors.New("corp code is required")
	}
	if opts.DeviceID == "" {
		opts.DeviceID = uuid.NewV4().String()
	}
	cc, err := newControlClient(opts.ControlServer, opts.DeviceID, "")
	if err != nil {
		return nil, err
	}
	linuxState := uuid.NewV4().String()

	meta, err := cc.fetchCorpMetadata(ctx, opts.CorpCode, linuxState, opts.SourceID)
	if err != nil {
		return nil, err
	}
	authURL := meta.AuthURL
	if opts.SourceID == "" && len(meta.IdenSourceList) > 0 {
		if len(meta.IdenSourceList) > 1 {
			var choices []string
			for _, src := range meta.IdenSourceList {
				choices = append(choices, fmt.Sprintf("%s (%s)", src.SourceID, src.AuthName))
			}
			return nil, fmt.Errorf("multiple identity sources available; pass --source-id with one of: %s", strings.Join(choices, ", "))
		}
		opts.SourceID = strings.TrimSpace(meta.IdenSourceList[0].SourceID)
		meta, err = cc.fetchCorpMetadata(ctx, opts.CorpCode, linuxState, opts.SourceID)
		if err != nil {
			return nil, err
		}
		if meta.AuthURL != "" {
			authURL = meta.AuthURL
		}
	}
	if authURL == "" {
		return nil, errors.New("control plane did not return an SSO authUrl")
	}

	fmt.Fprintf(opts.Out, "Open this URL in your browser to complete login (timeout %s):\n  %s\n", opts.Timeout, authURL)
	if !opts.NoBrowser {
		openBrowser(authURL)
	}
	fmt.Fprintln(opts.Out, "Waiting for authentication...")

	pollCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	cc.token, err = cc.pollLinuxToken(pollCtx, linuxState)
	if err != nil {
		return nil, err
	}

	state := &State{
		ControlServer: cc.baseURL,
		CorpCode:      opts.CorpCode,
		SourceID:      opts.SourceID,
		DeviceID:      opts.DeviceID,
		Token:         cc.token,
		UpdatedAt:     time.Now().UTC(),
	}
	// The token is worth saving even if nothing else could be fetched.
	if err := cc.syncState(ctx, state, opts.ErrOut); err != nil {
		fmt.Fprintln(opts.ErrOut, "warning:", err)
	}
	return state, nil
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
