// Package cli wires up the agentguard command hierarchy using cobra.
package cli

import (
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/Pringled/agentguard-go/internal/models"
	"github.com/Pringled/agentguard-go/internal/orchestrator"
	"github.com/Pringled/agentguard-go/internal/output"
	"github.com/Pringled/agentguard-go/internal/scanner"
	"github.com/Pringled/agentguard-go/internal/scanners"
)

// ErrCIThresholdExceeded is returned by runScan when --ci is active and a risk
// score meets or exceeds the --fail-on threshold. main.go maps this to os.Exit(1).
var ErrCIThresholdExceeded = errors.New("CI threshold exceeded")

// BuildInfo holds version metadata injected at build time via ldflags.
type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

type scanFlags struct {
	jsonOutput bool
	markdown   bool
	ci         bool
	failOn     float64
}

// ScanRunner is the function signature for running a scan and producing a report.
// Tests substitute a stub; production uses the real orchestrator.
type ScanRunner func() models.RiskReport

// realScanRunner builds the default scanner list and runs them concurrently.
func realScanRunner() models.RiskReport {
	allScanners := []scanner.Scanner{
		scanners.NewAPIKeyScanner(),
		scanners.NewAWSScanner(),
		scanners.NewAzureScanner(),
		scanners.NewGCPScanner(),
		scanners.NewLocalScanner(),
	}
	return orchestrator.New(allScanners).Run()
}

// NewRootCmd returns the root cobra command for agentguard.
func NewRootCmd(info BuildInfo) *cobra.Command {
	return NewRootCmdWithRunner(info, realScanRunner)
}

// NewRootCmdWithRunner returns the root cobra command with a custom ScanRunner.
// Tests use this to inject a stub that avoids real environment scans.
func NewRootCmdWithRunner(info BuildInfo, runner ScanRunner) *cobra.Command {
	root := &cobra.Command{
		Use:   "agentguard",
		Short: "Know your blast radius before running an AI agent",
		Long: `AgentGuard scans your current shell environment and reports what an AI agent
could do if run right now — covering cloud IAM, API keys, local tooling,
and Kubernetes access.

Quick start: agentguard scan`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmd.Help()
		},
	}
	root.AddCommand(newScanCmd(runner))
	root.AddCommand(newVersionCmd(info))
	return root
}

func newVersionCmd(info BuildInfo) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "agentguard %s (commit %s, built %s)\n", info.Version, info.Commit, info.Date)
		},
	}
}

func newScanCmd(runner ScanRunner) *cobra.Command {
	flags := &scanFlags{}
	cmd := &cobra.Command{
		Use:           "scan",
		Short:         "Scan the current shell environment for AI agent risk",
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(flags, runner, cmd.OutOrStdout())
		},
	}
	cmd.Flags().BoolVar(&flags.jsonOutput, "json", false, "Output results as JSON")
	cmd.Flags().BoolVar(&flags.markdown, "markdown", false, "Output results as Markdown")
	cmd.Flags().BoolVar(&flags.ci, "ci", false, "Exit 1 if any risk score is at or above the fail-on threshold")
	cmd.Flags().Float64Var(&flags.failOn, "fail-on", 3.0, "Minimum score (0–10) that triggers CI failure (used with --ci)")
	return cmd
}

func runScan(flags *scanFlags, runner ScanRunner, out io.Writer) error {
	// Validate mutually exclusive flags.
	if flags.jsonOutput && flags.markdown {
		return fmt.Errorf("--json and --markdown are mutually exclusive")
	}
	if flags.failOn < 0 || flags.failOn > 10 {
		return fmt.Errorf("--fail-on must be between 0 and 10, got %.1f", flags.failOn)
	}

	// Run all scanners concurrently.
	report := runner()

	// Render output.
	switch {
	case flags.jsonOutput:
		if err := (output.JSONFormatter{Out: out}).Render(report); err != nil {
			return fmt.Errorf("error writing JSON: %w", err)
		}
	case flags.markdown:
		(output.MarkdownFormatter{Out: out}).Render(report)
	default:
		(output.TableFormatter{Out: out}).Render(report)
	}

	// CI exit code logic: return a sentinel error if any score >= fail-on threshold.
	// main.go maps ErrCIThresholdExceeded to os.Exit(1), keeping this function testable.
	if flags.ci {
		for _, s := range []*models.RiskScore{report.Financial, report.Mutation, report.SecretExposure} {
			if s != nil && s.Score >= flags.failOn {
				return ErrCIThresholdExceeded
			}
		}
	}

	return nil
}
