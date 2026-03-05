package cli_test

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/Pringled/agentcheck/internal/cli"
	"github.com/Pringled/agentcheck/internal/config"
	"github.com/Pringled/agentcheck/internal/models"
)

// emptyReport returns a RiskReport with no findings; CI should not fire.
func emptyReport() models.RiskReport {
	return models.RiskReport{
		Summary: models.Summary{ScannersTotal: 5},
	}
}

// reportWithSeverity returns a RiskReport containing a single finding at the given severity.
func reportWithSeverity(sev models.Severity) models.RiskReport {
	finding := models.Finding{
		Scanner:     "test",
		Resource:    "TEST_RESOURCE",
		Severity:    sev,
		Description: "An AI agent running in this shell can access TEST_RESOURCE.",
	}
	results := []models.ScanResult{{ScannerName: "test", Findings: []models.Finding{finding}}}
	return models.RiskReport{
		ScanResults: results,
		Summary:     models.Summary{ScannersTotal: 1},
	}
}

// newTestRoot returns a root command backed by an empty-report stub runner.
func newTestRoot() *cobra.Command {
	return cli.NewRootCmdWithRunner(
		cli.BuildInfo{Version: "test", Commit: "abc1234", Date: "2026-01-01"},
		func(_ config.LoadResult) models.RiskReport { return emptyReport() },
	)
}

func TestVersionCommand(t *testing.T) {
	var buf bytes.Buffer
	cmd := cli.NewRootCmdWithRunner(
		cli.BuildInfo{Version: "1.2.3", Commit: "deadbeef", Date: "2026-02-27"},
		func(_ config.LoadResult) models.RiskReport { return emptyReport() },
	)
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"version"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got := buf.String()
	for _, want := range []string{"1.2.3", "deadbeef", "2026-02-27"} {
		if !strings.Contains(got, want) {
			t.Errorf("version output missing %q; got: %q", want, got)
		}
	}
}

func TestRootCmd_MutuallyExclusiveFlags(t *testing.T) {
	cmd := newTestRoot()
	var errBuf bytes.Buffer
	cmd.SetErr(&errBuf)
	cmd.SetArgs([]string{"--json", "--markdown"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error for --json + --markdown, got nil")
	}
	if !strings.Contains(err.Error(), "mutually exclusive") {
		t.Errorf("expected 'mutually exclusive' in error, got: %v", err)
	}
}

func TestRootCmd_FailOnInvalidValue(t *testing.T) {
	cases := []struct{ name, value string }{
		{"numeric", "7.0"},
		{"empty", ""},
		{"unknown word", "extreme"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newTestRoot()
			cmd.SetArgs([]string{"--fail-on", tc.value})
			err := cmd.Execute()
			if err == nil {
				t.Fatalf("expected error for --fail-on %q, got nil", tc.value)
			}
			if !strings.Contains(err.Error(), "--fail-on") {
				t.Errorf("expected '--fail-on' in error message, got: %v", err)
			}
		})
	}
}

func TestRootCmd_FailOnValidValues(t *testing.T) {
	for _, v := range []string{"low", "moderate", "high", "critical"} {
		cmd := newTestRoot()
		cmd.SetArgs([]string{"--fail-on", v})
		err := cmd.Execute()
		// An error is ok here (e.g. rendering), but must not be a --fail-on range error.
		if err != nil && strings.Contains(err.Error(), "--fail-on must be one of") {
			t.Errorf("--fail-on %q should be valid but got: %v", v, err)
		}
	}
}

func TestRootCmd_CIThresholdBehaviour(t *testing.T) {
	cases := []struct {
		name       string
		severity   models.Severity
		failOn     string
		wantExceed bool
	}{
		{"critical exceeds high", models.SeverityCritical, "high", true},
		{"high exact match", models.SeverityHigh, "high", true},
		{"low does not exceed high", models.SeverityLow, "high", false},
		{"uncertain never fails", models.SeverityUncertain, "low", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := cli.NewRootCmdWithRunner(
				cli.BuildInfo{Version: "test", Commit: "abc", Date: "2026-01-01"},
				func(_ config.LoadResult) models.RiskReport { return reportWithSeverity(tc.severity) },
			)
			var buf bytes.Buffer
			cmd.SetOut(&buf)
			cmd.SetArgs([]string{"--ci", "--fail-on", tc.failOn})
			err := cmd.Execute()
			exceeded := errors.Is(err, cli.ErrCIThresholdExceeded)
			if exceeded != tc.wantExceed {
				t.Errorf("CI exceeded = %v; want %v (err: %v)", exceeded, tc.wantExceed, err)
			}
		})
	}
}

func TestRootCmd_CIDoesNotPrintSentinelToStderr(t *testing.T) {
	cmd := cli.NewRootCmdWithRunner(
		cli.BuildInfo{Version: "test", Commit: "abc", Date: "2026-01-01"},
		func(_ config.LoadResult) models.RiskReport { return reportWithSeverity(models.SeverityCritical) },
	)
	var outBuf, errBuf bytes.Buffer
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	cmd.SetArgs([]string{"--ci", "--fail-on", "high"})
	cmd.Execute() //nolint:errcheck // we only care about stderr content here
	if strings.Contains(errBuf.String(), "CI threshold exceeded") {
		t.Errorf("cobra must not print sentinel to stderr; got: %q", errBuf.String())
	}
}

// writeConfigFile writes content to a temp file and returns its path.
func writeConfigFile(t *testing.T, content string) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "agentcheck-*.yaml")
	if err != nil {
		t.Fatalf("create temp config file: %v", err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatalf("write config file: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close config file: %v", err)
	}
	return f.Name()
}

// TestRootCmd_FailOnPrecedence verifies the three-level fail_on precedence:
// CLI flag → config fail_on → built-in default "high".
// All cases use AGENTCHECK_CONFIG so no real developer config is picked up.
func TestRootCmd_FailOnPrecedence(t *testing.T) {
	cases := []struct {
		name          string
		configContent string          // YAML written to AGENTCHECK_CONFIG
		args          []string        // args to pass (may include --fail-on)
		findingSev    models.Severity // severity produced by the stub runner
		wantExceed    bool
	}{
		{
			name:          "config fail_on used when flag absent",
			configContent: `fail_on: low`,
			args:          []string{"--ci"},
			findingSev:    models.SeverityLow,
			wantExceed:    true, // low threshold → LOW finding triggers CI
		},
		{
			name:          "explicit flag overrides config fail_on",
			configContent: `fail_on: low`,
			args:          []string{"--ci", "--fail-on", "high"},
			findingSev:    models.SeverityLow,
			wantExceed:    false, // high threshold → LOW finding does NOT trigger
		},
		{
			name:          "built-in default high when no config and no flag",
			configContent: ``, // no fail_on set
			args:          []string{"--ci"},
			findingSev:    models.SeverityModerate,
			wantExceed:    false, // default high → MODERATE does NOT trigger
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := writeConfigFile(t, tc.configContent)
			t.Setenv("AGENTCHECK_CONFIG", cfgPath)

			sev := tc.findingSev
			cmd := cli.NewRootCmdWithRunner(
				cli.BuildInfo{Version: "test", Commit: "abc", Date: "2026-01-01"},
				func(_ config.LoadResult) models.RiskReport { return reportWithSeverity(sev) },
			)
			var buf bytes.Buffer
			cmd.SetOut(&buf)
			cmd.SetArgs(tc.args)
			err := cmd.Execute()
			exceeded := errors.Is(err, cli.ErrCIThresholdExceeded)
			if exceeded != tc.wantExceed {
				t.Errorf("CI exceeded = %v; want %v (err: %v)", exceeded, tc.wantExceed, err)
			}
		})
	}
}

// TestRootCmd_LoadedConfigPassedThroughToRunner verifies that the runner receives
// the loaded config so it can gate extra_tool_checks on the config source's trust level.
// Wiring test: the runner receives the config and decides what to do with it.
func TestRootCmd_LoadedConfigPassedThroughToRunner(t *testing.T) {
	cfgPath := writeConfigFile(t, `
extra_tool_checks:
  - cmd: ["mycli", "whoami"]
    resource: mycli
    description: "mycli access"
`)
	t.Setenv("AGENTCHECK_CONFIG", cfgPath)

	var receivedCfg config.LoadResult
	cmd := cli.NewRootCmdWithRunner(
		cli.BuildInfo{Version: "test", Commit: "abc", Date: "2026-01-01"},
		func(cfg config.LoadResult) models.RiskReport {
			receivedCfg = cfg
			return emptyReport()
		},
	)
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// The runner must receive the config with the tool checks defined.
	if len(receivedCfg.Config.ExtraToolChecks) != 1 {
		t.Errorf("runner received %d tool checks, want 1", len(receivedCfg.Config.ExtraToolChecks))
	}
	// The source must be SourceEnvOverride (env var was set).
	if receivedCfg.Source != config.SourceEnvOverride {
		t.Errorf("runner received source %v, want SourceEnvOverride", receivedCfg.Source)
	}
}

// TestRootCmd_CwdConfigFailOn_Ignored verifies that fail_on from a CWD config
// (untrusted source) is NOT applied. A hostile repo must not be able to weaken
// CI policy by setting fail_on: critical in its .agentcheck.yaml.
func TestRootCmd_CwdConfigFailOn_Ignored(t *testing.T) {
	// Clear AGENTCHECK_CONFIG so the CWD path is used.
	t.Setenv("AGENTCHECK_CONFIG", "")

	// Write .agentcheck.yaml into a temp dir and chdir into it.
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/.agentcheck.yaml", []byte("fail_on: critical\n"), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	orig, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(orig); err != nil {
			t.Errorf("restore cwd: %v", err)
		}
	})
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}

	// With fail_on: critical from CWD (untrusted), the effective threshold must
	// remain the built-in default "high". A HIGH finding must therefore still trigger CI.
	cmd := cli.NewRootCmdWithRunner(
		cli.BuildInfo{Version: "test", Commit: "abc", Date: "2026-01-01"},
		func(_ config.LoadResult) models.RiskReport { return reportWithSeverity(models.SeverityHigh) },
	)
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"--ci"}) // no --fail-on flag; CWD fail_on must be ignored
	err = cmd.Execute()
	if !errors.Is(err, cli.ErrCIThresholdExceeded) {
		t.Error("CWD config fail_on: critical must be ignored; HIGH finding should trigger CI at the built-in 'high' threshold")
	}
}

// TestRootCmd_CwdConfigExtraToolChecks_Ignored verifies that extra_tool_checks from a CWD
// config (untrusted source) are NOT passed to scanners. A hostile repo must not be able to
// run arbitrary commands by planting tool checks in its .agentcheck.yaml.
func TestRootCmd_CwdConfigExtraToolChecks_Ignored(t *testing.T) {
	t.Setenv("AGENTCHECK_CONFIG", "")

	dir := t.TempDir()
	yaml := "extra_tool_checks:\n  - cmd: [\"echo\", \"hello\"]\n    resource: test-resource\n    description: test check\n    severity: critical\n"
	if err := os.WriteFile(dir+"/.agentcheck.yaml", []byte(yaml), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	orig, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(orig); err != nil {
			t.Errorf("restore cwd: %v", err)
		}
	})
	if err := os.Chdir(dir); err != nil {
		t.Fatalf("chdir: %v", err)
	}

	var receivedCfg config.LoadResult
	cmd := cli.NewRootCmdWithRunner(
		cli.BuildInfo{Version: "test", Commit: "abc", Date: "2026-01-01"},
		func(cfg config.LoadResult) models.RiskReport {
			receivedCfg = cfg
			return emptyReport()
		},
	)
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// The runner must receive the raw config (which has the checks), but the
	// real scanner runner must not apply them for untrusted sources. We verify
	// that the source is indeed untrusted (CWD), so the boundary is correctly
	// identified — enforced in realScanRunner via cfg.Source.Trusted().
	if receivedCfg.Source.Trusted() {
		t.Errorf("CWD config source must not be trusted, got %v", receivedCfg.Source)
	}
	if len(receivedCfg.Config.ExtraToolChecks) == 0 {
		t.Error("config should have parsed extra_tool_checks from CWD (to confirm the field is present but untrusted)")
	}
}
