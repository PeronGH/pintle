package main

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
	"uuid"
)

const defaultLoginTimeout = 5 * time.Minute

type loginOptions struct {
	ControlServer string
	CorpCode      string
	DeviceID      string
	SourceID      string
	Timeout       time.Duration
	NoBrowser     bool
	Out           io.Writer
	Prompt        func(ctx context.Context, label string) (string, error)
}

func runLoginFlow(ctx context.Context, opts loginOptions) (*Auth, error) {
	out := cmp.Or[io.Writer](opts.Out, os.Stdout)
	if opts.Timeout <= 0 {
		opts.Timeout = defaultLoginTimeout
	}
	if strings.TrimSpace(opts.ControlServer) == "" && opts.Prompt != nil {
		val, err := opts.Prompt(ctx, "Control server URL (e.g. https://ztna.example.com:8443): ")
		if err != nil {
			return nil, err
		}
		opts.ControlServer = val
	}
	if strings.TrimSpace(opts.CorpCode) == "" && opts.Prompt != nil {
		val, err := opts.Prompt(ctx, "Corp code: ")
		if err != nil {
			return nil, err
		}
		opts.CorpCode = val
	}
	opts.CorpCode = strings.TrimSpace(opts.CorpCode)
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
			if opts.Prompt == nil {
				var choices []string
				for _, src := range meta.IdenSourceList {
					choices = append(choices, fmt.Sprintf("%s (%s)", src.SourceID, src.AuthName))
				}
				return nil, fmt.Errorf("multiple identity sources available; pass --source-id with one of: %s", strings.Join(choices, ", "))
			}
			fmt.Fprintln(out, "Multiple identity sources available:")
			for i, src := range meta.IdenSourceList {
				fmt.Fprintf(out, "  %d) %s (%s)\n", i+1, src.SourceID, src.AuthName)
			}
			choice, err := opts.Prompt(ctx, fmt.Sprintf("Select identity source [1-%d]: ", len(meta.IdenSourceList)))
			if err != nil {
				return nil, err
			}
			choice = strings.TrimSpace(choice)
			if n, err := strconv.Atoi(choice); err == nil && n >= 1 && n <= len(meta.IdenSourceList) {
				opts.SourceID = strings.TrimSpace(meta.IdenSourceList[n-1].SourceID)
			} else {
				for _, src := range meta.IdenSourceList {
					if choice != "" && strings.TrimSpace(src.SourceID) == choice {
						opts.SourceID = choice
						break
					}
				}
				if opts.SourceID == "" {
					return nil, fmt.Errorf("invalid identity source selection %q", choice)
				}
			}
		} else {
			opts.SourceID = strings.TrimSpace(meta.IdenSourceList[0].SourceID)
		}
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

	fmt.Fprintf(out, "Open this URL in your browser to complete login (timeout %s):\n  %s\n", opts.Timeout, authURL)
	if !opts.NoBrowser {
		openBrowser(authURL)
	}
	fmt.Fprintln(out, "Waiting for authentication...")

	pollCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	token, err := cc.pollLinuxToken(pollCtx, linuxState)
	if err != nil {
		return nil, err
	}

	return &Auth{
		ControlServer: cc.baseURL,
		CorpCode:      opts.CorpCode,
		SourceID:      opts.SourceID,
		DeviceID:      opts.DeviceID,
		Token:         token,
	}, nil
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

func isInteractive(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func newLinePrompter(in io.Reader, out io.Writer) func(context.Context, string) (string, error) {
	br := bufio.NewReader(in)
	return func(ctx context.Context, label string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if _, err := fmt.Fprint(out, label); err != nil {
			return "", err
		}
		type result struct {
			line string
			err  error
		}
		ch := make(chan result, 1)
		go func() {
			line, err := br.ReadString('\n')
			ch <- result{line: line, err: err}
		}()
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case res := <-ch:
			if res.err != nil && (!errors.Is(res.err, io.EOF) || res.line == "") {
				return "", res.err
			}
			return strings.TrimSpace(res.line), nil
		}
	}
}
