package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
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
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w (run \"yunshu login\" first)", err)
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &s, nil
}

// saveState replaces path atomically. os.CreateTemp gives the file mode 0600.
func saveState(path string, s *State) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".yunshu-state-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(data, '\n'))
	if err := errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (s *State) summary() string {
	return fmt.Sprintf("corp=%s, device_id=%s, ia/ga=%d POPs, pa=%d POPs, conn_groups=%d",
		s.CorpCode, s.DeviceID, len(s.IA), len(s.PA), len(s.ConnGroups))
}

func (s *State) popsForLine(line string) ([]POP, error) {
	switch line {
	case "ia", "ga":
		return s.IA, nil
	case "pa":
		return s.PA, nil
	default:
		return nil, fmt.Errorf("unsupported line %q (expected ia, ga, or pa)", line)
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
	pinned := make(map[string]string)
	for _, p := range slices.Concat(prev.IA, prev.PA) {
		if p.Fingerprint != "" {
			pinned[p.Server] = p.Fingerprint
		}
	}
	for _, pops := range [][]POP{s.IA, s.PA} {
		for i := range pops {
			pops[i].Fingerprint = cmp.Or(pops[i].Fingerprint, pinned[pops[i].Server])
		}
	}
}
