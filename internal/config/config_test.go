package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pringled/agentcheck/internal/config"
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
	result, err := config.LoadWithEnv(
		func(string) string { return "" },
		func() (string, error) { return tmp, nil },
		func() (string, error) { return tmp, nil },
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	cfg := result.Config
	if cfg.FailOn != "" || len(cfg.ExtraEnvKeys) != 0 || len(cfg.ExtraCredentialFiles) != 0 || len(cfg.ExtraToolChecks) != 0 {
		t.Errorf("expected zero-value Config, got %+v", cfg)
	}
	if result.Source != config.SourceNone {
		t.Errorf("Source = %v, want SourceNone", result.Source)
	}
}

func TestLoad_CwdFile(t *testing.T) {
	tmp := t.TempDir()
	writeFile(t, tmp, ".agentcheck.yaml", `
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
	result, err := config.LoadWithEnv(
		func(string) string { return "" },
		func() (string, error) { return tmp, nil },
		func() (string, error) { return "", nil },
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	cfg := result.Config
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
	if result.Source != config.SourceCwd {
		t.Errorf("Source = %v, want SourceCwd", result.Source)
	}
}

func TestLoad_HomeFile(t *testing.T) {
	cwdTmp := t.TempDir()
	homeTmp := t.TempDir()
	writeFile(t, homeTmp, ".agentcheck.yaml", `fail_on: critical`)

	result, err := config.LoadWithEnv(
		func(string) string { return "" },
		func() (string, error) { return cwdTmp, nil },
		func() (string, error) { return homeTmp, nil },
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Config.FailOn != "critical" {
		t.Errorf("FailOn = %q, want %q", result.Config.FailOn, "critical")
	}
	if result.Source != config.SourceHome {
		t.Errorf("Source = %v, want SourceHome", result.Source)
	}
}

func TestLoad_CwdTakesPrecedenceOverHome(t *testing.T) {
	cwdTmp := t.TempDir()
	homeTmp := t.TempDir()
	writeFile(t, cwdTmp, ".agentcheck.yaml", `fail_on: moderate`)
	writeFile(t, homeTmp, ".agentcheck.yaml", `fail_on: critical`)

	result, err := config.LoadWithEnv(
		func(string) string { return "" },
		func() (string, error) { return cwdTmp, nil },
		func() (string, error) { return homeTmp, nil },
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Config.FailOn != "moderate" {
		t.Errorf("FailOn = %q, want %q (cwd should win over home)", result.Config.FailOn, "moderate")
	}
	if result.Source != config.SourceCwd {
		t.Errorf("Source = %v, want SourceCwd", result.Source)
	}
}

func TestLoad_EnvOverride(t *testing.T) {
	tmp := t.TempDir()
	p := writeFile(t, tmp, "custom.yaml", `fail_on: low`)

	result, err := config.LoadWithEnv(
		func(key string) string {
			if key == "AGENTCHECK_CONFIG" {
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
	if result.Config.FailOn != "low" {
		t.Errorf("FailOn = %q, want %q", result.Config.FailOn, "low")
	}
	if result.Source != config.SourceEnvOverride {
		t.Errorf("Source = %v, want SourceEnvOverride", result.Source)
	}
}

func TestLoad_EnvOverride_Missing(t *testing.T) {
	_, err := config.LoadWithEnv(
		func(key string) string {
			if key == "AGENTCHECK_CONFIG" {
				return "/nonexistent/path/.agentcheck.yaml"
			}
			return ""
		},
		func() (string, error) { return t.TempDir(), nil },
		func() (string, error) { return t.TempDir(), nil },
	)
	if err == nil {
		t.Error("expected error for missing AGENTCHECK_CONFIG file, got nil")
	}
}

func TestLoad_InvalidYAML(t *testing.T) {
	tmp := t.TempDir()
	writeFile(t, tmp, ".agentcheck.yaml", `fail_on: [this is not valid yaml for a string`)

	_, err := config.LoadWithEnv(
		func(string) string { return "" },
		func() (string, error) { return tmp, nil },
		func() (string, error) { return "", nil },
	)
	if err == nil {
		t.Error("expected error for invalid YAML, got nil")
	}
}

// TestLoadFrom_UnknownFields verifies that unknown fields in the config file are rejected.
// KnownFields(true) is set on the decoder, so unknown fields must produce an error.
func TestLoadFrom_UnknownFields(t *testing.T) {
	tmp := t.TempDir()
	p := writeFile(t, tmp, ".agentcheck.yaml", `
fail_on: high
totally_unknown_field: "should be rejected"
another_unknown: 42
`)
	_, err := config.LoadFrom(p)
	if err == nil {
		t.Fatal("expected error for unknown fields (strict YAML parsing), got nil")
	}
}

// TestLoadFrom_ValidationErrors verifies that invalid config fields are rejected.
// Each case writes a YAML snippet, calls LoadFrom, and asserts an error containing wantErrContains.
func TestLoadFrom_ValidationErrors(t *testing.T) {
	cases := []struct {
		name            string
		yaml            string
		wantErrContains string
	}{
		{
			name:            "invalid fail_on value",
			yaml:            `fail_on: bogus`,
			wantErrContains: "fail_on",
		},
		{
			name: "tool check missing cmd",
			yaml: `
extra_tool_checks:
  - resource: sometool
    description: "does something"
`,
			wantErrContains: "cmd",
		},
		{
			name: "tool check missing resource",
			yaml: `
extra_tool_checks:
  - cmd: ["sometool", "whoami"]
    description: "does something"
`,
			wantErrContains: "resource",
		},
		{
			name: "tool check missing description",
			yaml: `
extra_tool_checks:
  - cmd: ["sometool", "whoami"]
    resource: sometool
`,
			wantErrContains: "description",
		},
		{
			name: "tool check invalid severity",
			yaml: `
extra_tool_checks:
  - cmd: ["sometool", "whoami"]
    resource: sometool
    description: "does something"
    severity: extreme
`,
			wantErrContains: "severity",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			p := writeFile(t, tmp, ".agentcheck.yaml", tc.yaml)
			_, err := config.LoadFrom(p)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErrContains)
			}
			if !strings.Contains(err.Error(), tc.wantErrContains) {
				t.Errorf("error should contain %q; got: %v", tc.wantErrContains, err)
			}
		})
	}
}

// TestSource_Trusted verifies the Trusted() method on Source values.
func TestSource_Trusted(t *testing.T) {
	cases := []struct {
		source  config.Source
		trusted bool
	}{
		{config.SourceNone, false},
		{config.SourceCwd, false},
		{config.SourceHome, true},
		{config.SourceEnvOverride, true},
	}
	for _, tc := range cases {
		if got := tc.source.Trusted(); got != tc.trusted {
			t.Errorf("Source(%v).Trusted() = %v, want %v", tc.source, got, tc.trusted)
		}
	}
}
