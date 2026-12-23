package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const defaultStateFile = "yunshu-state.json"

// State holds the persisted login credentials and control-plane tunnel metadata.
type State struct {
	ControlServer string          `json:"control_server"`
	CorpCode      string          `json:"corp_code"`
	SourceID      string          `json:"source_id,omitempty"`
	DeviceID      string          `json:"device_id"`
	Token         string          `json:"token"`
	UserAttr      json.RawMessage `json:"user_attr,omitempty"`
	IA            []POP           `json:"ia,omitempty"`
	PA            []POP           `json:"pa,omitempty"`
	ConnGroups    []ConnGroup     `json:"conn_groups,omitempty"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

// ConnGroup describes a PA backend connector/egress group returned by pa_v3.
type ConnGroup struct {
	GroupID string `json:"group_id"`
	Name    string `json:"name"`
	Region  string `json:"region,omitempty"`
	Type    string `json:"type,omitempty"`
	Usage   int    `json:"usage,omitempty"`
}

// POP describes a single Yunshu tunnel endpoint returned by the control plane.
type POP struct {
	Server      string `json:"server"`
	SNI         string `json:"sni,omitempty"`
	Region      string `json:"region,omitempty"`
	Cluster     string `json:"cluster,omitempty"`
	Priority    int    `json:"priority,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

func loadState(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &s, nil
}

func saveState(path string, s *State) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".yunshu-state-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (s *State) popsForLine(line string) ([]POP, error) {
	switch line {
	case "ia":
		return s.IA, nil
	case "pa":
		return s.PA, nil
	default:
		return nil, fmt.Errorf("unsupported line %q (expected ia or pa)", line)
	}
}

func (s *State) selectPOP(line, override string) (POP, error) {
	pops, err := s.popsForLine(line)
	if err != nil {
		return POP{}, err
	}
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
		return POP{}, fmt.Errorf("no %s POP servers in state (specify --server or re-run login)", line)
	}
	return pops[0], nil
}

// preserveFingerprints copies any manually pinned SSH host key fingerprints
// from prev onto matching POP servers in s.
func (s *State) preserveFingerprints(prev *State) {
	if prev == nil {
		return
	}
	fp := make(map[string]string, len(prev.IA)+len(prev.PA))
	for _, p := range prev.IA {
		if p.Fingerprint != "" {
			fp[p.Server] = p.Fingerprint
		}
	}
	for _, p := range prev.PA {
		if p.Fingerprint != "" {
			fp[p.Server] = p.Fingerprint
		}
	}
	for i := range s.IA {
		if f := fp[s.IA[i].Server]; f != "" && s.IA[i].Fingerprint == "" {
			s.IA[i].Fingerprint = f
		}
	}
	for i := range s.PA {
		if f := fp[s.PA[i].Server]; f != "" && s.PA[i].Fingerprint == "" {
			s.PA[i].Fingerprint = f
		}
	}
}

func normalizeControlServer(raw string) (string, error) {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return "", errors.New("control server is required")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid control server %q", raw)
	}
	return s, nil
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
