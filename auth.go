package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// defaultAuthPath is relative if the user has no config directory.
func defaultAuthPath() string {
	dir, _ := os.UserConfigDir()
	return filepath.Join(dir, "pintle", "auth.json")
}

// Auth holds the persisted login credentials.
type Auth struct {
	ControlServer string `json:"control_server"`
	CorpCode      string `json:"corp_code"`
	SourceID      string `json:"source_id,omitempty"`
	DeviceID      string `json:"device_id"`
	Token         string `json:"token"`
}

func loadAuth(path string) (*Auth, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w (run \"pintle login\" first)", err)
	}
	if err != nil {
		return nil, err
	}
	var a Auth
	if err := json.Unmarshal(data, &a); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &a, nil
}

// saveAuth replaces path atomically. os.CreateTemp gives the file mode 0600.
func saveAuth(path string, a *Auth) error {
	data, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".pintle-auth-*.tmp")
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

func (a *Auth) controlClient() (*controlClient, error) {
	return newControlClient(a.ControlServer, a.DeviceID, a.Token)
}

func (a *Auth) summary() string {
	return fmt.Sprintf("corp=%s, device_id=%s", a.CorpCode, a.DeviceID)
}
