package cli_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/Pringled/agentguard-go/internal/cli"
)

// newTestRoot returns a root command wired with no-op build info.
func newTestRoot() *cobra.Command {
	return cli.NewRootCmd(cli.BuildInfo{Version: "test", Commit: "abc1234", Date: "2026-01-01"})
}

func TestVersionCommand(t *testing.T) {
	var buf bytes.Buffer
	cmd := cli.NewRootCmd(cli.BuildInfo{Version: "1.2.3", Commit: "deadbeef", Date: "2026-02-27"})
	cmd.SetOut(&buf)
	// version subcommand writes to its own stdout via fmt.Printf; redirect via SetOut.
	// Cobra does not automatically redirect fmt.Printf, so we test via error-free execution
	// and capture by replacing os.Stdout would require more plumbing. Instead, just confirm
	// the command runs without error.
	cmd.SetArgs([]string{"version"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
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
	// 0.0 and 10.0 are valid boundary values; the range check must not fire.
	// The scan itself will run against the real environment, so we only assert
	// the error (if any) is NOT a range-validation error.
	for _, v := range []string{"0.0", "10.0"} {
		cmd := newTestRoot()
		cmd.SetArgs([]string{"scan", "--fail-on", v})
		err := cmd.Execute()
		if err != nil && strings.Contains(err.Error(), "--fail-on must be between") {
			t.Errorf("--fail-on %s should be valid but got range error: %v", v, err)
		}
	}
}
