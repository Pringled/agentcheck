package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Pringled/agentscan/internal/config"
)

// writeFile writes content to a file in dir, returning its path.
func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("writeFile: %v", err)
	}
	return p
}

func TestLoad_NoFile(t *testing.T) {
	tmp := t.TempDir()
	cfg, err := config.LoadWithEnv(
		func(string) string { return "" },
		func() (string, error) { return tmp, nil },
		func() (string, error) { return tmp, nil },
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.FailOn != "" || len(cfg.ExtraEnvKeys) != 0 || len(cfg.ExtraCredentialFiles) != 0 || len(cfg.ExtraToolChecks) != 0 {
		t.Errorf("expected zero-value Config, got %+v", cfg)
	}
}

func TestLoad_CwdFile(t *testing.T) {
	tmp := t.TempDir()
	writeFile(t, tmp, ".agentscan.yaml", `
fail_on: low
extra_env_keys:
  - MY_TOKEN
extra_credential_files:
  - path: ~/.corp/token
    label: Corp token
extra_tool_checks:
  - cmd: ["mycli", "whoami"]
    resource: mycli
    severity: moderate
    description: "mycli access"
`)
	cfg, err := config.LoadWithEnv(
		func(string) string { return "" },
		func() (string, error) { return tmp, nil },
		func() (string, error) { return "", nil },
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.FailOn != "low" {
		t.Errorf("FailOn = %q, want %q", cfg.FailOn, "low")
	}
	if len(cfg.ExtraEnvKeys) != 1 || cfg.ExtraEnvKeys[0] != "MY_TOKEN" {
		t.Errorf("ExtraEnvKeys = %v, want [MY_TOKEN]", cfg.ExtraEnvKeys)
	}
	if len(cfg.ExtraCredentialFiles) != 1 || cfg.ExtraCredentialFiles[0].Path != "~/.corp/token" {
		t.Errorf("ExtraCredentialFiles = %v, unexpected", cfg.ExtraCredentialFiles)
	}
	if len(cfg.ExtraToolChecks) != 1 || cfg.ExtraToolChecks[0].Resource != "mycli" {
		t.Errorf("ExtraToolChecks = %v, unexpected", cfg.ExtraToolChecks)
	}
}

func TestLoad_HomeFile(t *testing.T) {
	cwdTmp := t.TempDir()
	homeTmp := t.TempDir()
	writeFile(t, homeTmp, ".agentscan.yaml", `fail_on: critical`)

	cfg, err := config.LoadWithEnv(
		func(string) string { return "" },
		func() (string, error) { return cwdTmp, nil },
		func() (string, error) { return homeTmp, nil },
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.FailOn != "critical" {
		t.Errorf("FailOn = %q, want %q", cfg.FailOn, "critical")
	}
}

func TestLoad_CwdTakesPrecedenceOverHome(t *testing.T) {
	cwdTmp := t.TempDir()
	homeTmp := t.TempDir()
	writeFile(t, cwdTmp, ".agentscan.yaml", `fail_on: moderate`)
	writeFile(t, homeTmp, ".agentscan.yaml", `fail_on: critical`)

	cfg, err := config.LoadWithEnv(
		func(string) string { return "" },
		func() (string, error) { return cwdTmp, nil },
		func() (string, error) { return homeTmp, nil },
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.FailOn != "moderate" {
		t.Errorf("FailOn = %q, want %q (cwd should win over home)", cfg.FailOn, "moderate")
	}
}

func TestLoad_EnvOverride(t *testing.T) {
	tmp := t.TempDir()
	p := writeFile(t, tmp, "custom.yaml", `fail_on: low`)

	cfg, err := config.LoadWithEnv(
		func(key string) string {
			if key == "AGENTSCAN_CONFIG" {
				return p
			}
			return ""
		},
		func() (string, error) { return t.TempDir(), nil },
		func() (string, error) { return t.TempDir(), nil },
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.FailOn != "low" {
		t.Errorf("FailOn = %q, want %q", cfg.FailOn, "low")
	}
}

func TestLoad_EnvOverride_Missing(t *testing.T) {
	_, err := config.LoadWithEnv(
		func(key string) string {
			if key == "AGENTSCAN_CONFIG" {
				return "/nonexistent/path/.agentscan.yaml"
			}
			return ""
		},
		func() (string, error) { return t.TempDir(), nil },
		func() (string, error) { return t.TempDir(), nil },
	)
	if err == nil {
		t.Error("expected error for missing AGENTSCAN_CONFIG file, got nil")
	}
}

func TestLoad_InvalidYAML(t *testing.T) {
	tmp := t.TempDir()
	writeFile(t, tmp, ".agentscan.yaml", `fail_on: [this is not valid yaml for a string`)

	_, err := config.LoadWithEnv(
		func(string) string { return "" },
		func() (string, error) { return tmp, nil },
		func() (string, error) { return "", nil },
	)
	if err == nil {
		t.Error("expected error for invalid YAML, got nil")
	}
}

func TestLoadFrom_UnknownFields(t *testing.T) {
	tmp := t.TempDir()
	p := writeFile(t, tmp, ".agentscan.yaml", `
fail_on: high
totally_unknown_field: "should be silently ignored"
another_unknown: 42
`)
	cfg, err := config.LoadFrom(p)
	if err != nil {
		t.Fatalf("unexpected error for unknown fields: %v", err)
	}
	if cfg.FailOn != "high" {
		t.Errorf("FailOn = %q, want %q", cfg.FailOn, "high")
	}
}
