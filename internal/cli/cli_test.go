package cli_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/Pringled/agentscan/internal/cli"
	"github.com/Pringled/agentscan/internal/models"
)

// emptyReport returns a RiskReport with no findings — CI should not fire.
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
		func() models.RiskReport { return emptyReport() },
	)
}

func TestVersionCommand(t *testing.T) {
	var buf bytes.Buffer
	cmd := cli.NewRootCmdWithRunner(
		cli.BuildInfo{Version: "1.2.3", Commit: "deadbeef", Date: "2026-02-27"},
		func() models.RiskReport { return emptyReport() },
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

func TestRootCmd_CIThresholdExceeded_ReturnsSentinel(t *testing.T) {
	cmd := cli.NewRootCmdWithRunner(
		cli.BuildInfo{Version: "test", Commit: "abc", Date: "2026-01-01"},
		func() models.RiskReport { return reportWithSeverity(models.SeverityCritical) },
	)
	cmd.SetArgs([]string{"--ci", "--fail-on", "high"})
	var outBuf, errBuf bytes.Buffer
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected ErrCIThresholdExceeded, got nil")
	}
	if !errors.Is(err, cli.ErrCIThresholdExceeded) {
		t.Errorf("expected ErrCIThresholdExceeded, got: %v", err)
	}
	// SilenceErrors on root cmd must suppress cobra printing the sentinel to stderr.
	if strings.Contains(errBuf.String(), "CI threshold exceeded") {
		t.Errorf("cobra should not print sentinel error to stderr, but got: %q", errBuf.String())
	}
}

func TestRootCmd_CIThresholdNotExceeded_ReturnsNil(t *testing.T) {
	// A LOW finding does not trigger --fail-on high.
	cmd := cli.NewRootCmdWithRunner(
		cli.BuildInfo{Version: "test", Commit: "abc", Date: "2026-01-01"},
		func() models.RiskReport { return reportWithSeverity(models.SeverityLow) },
	)
	cmd.SetArgs([]string{"--ci", "--fail-on", "high"})
	var outBuf, errBuf bytes.Buffer
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	if err := cmd.Execute(); err != nil {
		t.Errorf("expected no error for LOW finding with --fail-on high, got: %v", err)
	}
}

func TestRootCmd_CIUncertainNeverFails(t *testing.T) {
	// UNCERTAIN findings must never trigger CI failure regardless of --fail-on.
	cmd := cli.NewRootCmdWithRunner(
		cli.BuildInfo{Version: "test", Commit: "abc", Date: "2026-01-01"},
		func() models.RiskReport { return reportWithSeverity(models.SeverityUncertain) },
	)
	cmd.SetArgs([]string{"--ci", "--fail-on", "low"})
	var outBuf bytes.Buffer
	cmd.SetOut(&outBuf)
	if err := cmd.Execute(); err != nil {
		t.Errorf("UNCERTAIN finding should never trigger CI failure, got: %v", err)
	}
}

func TestRootCmd_CIThreshold_ExactMatch(t *testing.T) {
	// A HIGH finding with --fail-on high must trigger (>= not just >).
	cmd := cli.NewRootCmdWithRunner(
		cli.BuildInfo{Version: "test", Commit: "abc", Date: "2026-01-01"},
		func() models.RiskReport { return reportWithSeverity(models.SeverityHigh) },
	)
	cmd.SetArgs([]string{"--ci", "--fail-on", "high"})
	var outBuf bytes.Buffer
	cmd.SetOut(&outBuf)
	err := cmd.Execute()
	if !errors.Is(err, cli.ErrCIThresholdExceeded) {
		t.Errorf("HIGH finding with --fail-on high must trigger CI; got: %v", err)
	}
}
