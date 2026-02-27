package cli_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/Pringled/agentguard-go/internal/cli"
	"github.com/Pringled/agentguard-go/internal/models"
)

// zeroScoreReport returns a RiskReport where every score is exactly 0.0.
// Used by tests that need the CI check to NOT fire.
func zeroScoreReport() models.RiskReport {
	zero := func(score float64) *models.RiskScore {
		return &models.RiskScore{Score: score, Label: models.SeverityLow}
	}
	return models.RiskReport{
		Financial:      zero(0),
		Mutation:       zero(0),
		SecretExposure: zero(0),
	}
}

// highScoreReport returns a RiskReport where every score is 10.0 (always triggers CI).
func highScoreReport() models.RiskReport {
	high := func() *models.RiskScore {
		return &models.RiskScore{Score: 10, Label: models.SeverityCritical}
	}
	return models.RiskReport{
		Financial:      high(),
		Mutation:       high(),
		SecretExposure: high(),
	}
}

// newTestRoot returns a root command backed by a zero-score stub runner.
func newTestRoot() *cobra.Command {
	return cli.NewRootCmdWithRunner(
		cli.BuildInfo{Version: "test", Commit: "abc1234", Date: "2026-01-01"},
		func() models.RiskReport { return zeroScoreReport() },
	)
}

func TestVersionCommand(t *testing.T) {
	var buf bytes.Buffer
	cmd := cli.NewRootCmdWithRunner(
		cli.BuildInfo{Version: "1.2.3", Commit: "deadbeef", Date: "2026-02-27"},
		func() models.RiskReport { return zeroScoreReport() },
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

func TestScanCmd_MutuallyExclusiveFlags(t *testing.T) {
	cmd := newTestRoot()
	var errBuf bytes.Buffer
	cmd.SetErr(&errBuf)
	cmd.SetArgs([]string{"scan", "--json", "--markdown"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error for --json + --markdown, got nil")
	}
	if !strings.Contains(err.Error(), "mutually exclusive") {
		t.Errorf("expected 'mutually exclusive' in error, got: %v", err)
	}
}

func TestScanCmd_FailOnOutOfRange(t *testing.T) {
	tests := []struct {
		name  string
		value string
	}{
		{"negative", "-1.0"},
		{"above max", "11.0"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newTestRoot()
			cmd.SetArgs([]string{"scan", "--fail-on", tc.value})
			err := cmd.Execute()
			if err == nil {
				t.Fatalf("expected error for --fail-on %s, got nil", tc.value)
			}
			if !strings.Contains(err.Error(), "--fail-on") {
				t.Errorf("expected '--fail-on' in error message, got: %v", err)
			}
		})
	}
}

func TestScanCmd_FailOnBoundaryValid(t *testing.T) {
	// 0.0 and 10.0 are valid boundaries. With a zero-score stub, --fail-on 0.0 will fire
	// the CI check, so we use --ci=false here to isolate the range-validation logic only.
	for _, v := range []string{"0.0", "10.0"} {
		cmd := newTestRoot()
		cmd.SetArgs([]string{"scan", "--fail-on", v})
		err := cmd.Execute()
		if err != nil && strings.Contains(err.Error(), "--fail-on must be between") {
			t.Errorf("--fail-on %s should be valid but got range error: %v", v, err)
		}
	}
}

func TestScanCmd_CIThresholdExceeded_ReturnsSentinel(t *testing.T) {
	// Stub returns scores of 10 — any non-zero --fail-on will fire.
	cmd := cli.NewRootCmdWithRunner(
		cli.BuildInfo{Version: "test", Commit: "abc", Date: "2026-01-01"},
		func() models.RiskReport { return highScoreReport() },
	)
	cmd.SetArgs([]string{"scan", "--ci", "--fail-on", "3.0"})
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
	// SilenceErrors on scan cmd must suppress cobra printing the sentinel to stderr.
	if strings.Contains(errBuf.String(), "CI threshold exceeded") {
		t.Errorf("cobra should not print sentinel error to stderr, but got: %q", errBuf.String())
	}
}

func TestScanCmd_CIThresholdNotExceeded_ReturnsNil(t *testing.T) {
	// Stub returns scores of 0 — threshold of 3 must NOT fire.
	cmd := cli.NewRootCmdWithRunner(
		cli.BuildInfo{Version: "test", Commit: "abc", Date: "2026-01-01"},
		func() models.RiskReport { return zeroScoreReport() },
	)
	cmd.SetArgs([]string{"scan", "--ci", "--fail-on", "3.0"})
	var outBuf, errBuf bytes.Buffer
	cmd.SetOut(&outBuf)
	cmd.SetErr(&errBuf)
	if err := cmd.Execute(); err != nil {
		t.Errorf("expected no error for zero scores with --fail-on 3.0, got: %v", err)
	}
}
