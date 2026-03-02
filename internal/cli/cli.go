// Package cli wires up the agentscan command using cobra.
package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Pringled/agentscan/internal/config"
	"github.com/Pringled/agentscan/internal/models"
	"github.com/Pringled/agentscan/internal/output"
	"github.com/Pringled/agentscan/internal/scan"
)

// ErrCIThresholdExceeded is returned by the root command when --ci is active and any
// finding meets or exceeds the --fail-on severity threshold. main.go maps this to os.Exit(1).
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
	// failOn holds the --fail-on CLI value. Empty string means the flag was not set
	// and the effective threshold will be resolved from config or the built-in default.
	failOn string
}

// validSeverities is the ordered set of accepted --fail-on values, from least to most severe.
var validSeverities = []models.Severity{
	models.SeverityLow,
	models.SeverityModerate,
	models.SeverityHigh,
	models.SeverityCritical,
}

// ScanRunner is the function signature for running a scan and producing a report.
// Tests substitute a stub; production uses the real orchestrator.
type ScanRunner func() models.RiskReport

// realScanRunner builds the default scanner list and runs them concurrently.
// It loads user config from .agentscan.yaml (if present) and passes any
// extra env keys, credential files, and tool checks to the appropriate scanners.
func realScanRunner() models.RiskReport {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentscan: warning: could not load config: %v\n", err) //nolint:errcheck // stderr write failure is unrecoverable
		cfg = config.Config{}
	}
	allScanners := []scan.Scanner{
		scan.NewAPIKeyScannerWithConfig(cfg),
		scan.NewAWSScanner(),
		scan.NewAzureScanner(),
		scan.NewGCPScanner(),
		scan.NewLocalScannerWithConfig(cfg),
	}
	results := scan.RunAll(allScanners)
	return models.RiskReport{
		ScanResults: results,
		Summary:     scan.Summarise(results),
	}
}

// NewRootCmd returns the root cobra command for agentscan.
func NewRootCmd(info BuildInfo) *cobra.Command {
	return NewRootCmdWithRunner(info, realScanRunner)
}

// NewRootCmdWithRunner returns the root cobra command with a custom ScanRunner.
// Tests use this to inject a stub that avoids real environment scans.
func NewRootCmdWithRunner(info BuildInfo, runner ScanRunner) *cobra.Command {
	flags := &scanFlags{}

	root := &cobra.Command{
		Use:   "agentscan",
		Short: "Know your blast radius before running an AI agent",
		Long: `agentscan scans your current shell environment and reports what an AI agent
could do if run right now, covering cloud IAM, API keys, local tooling,
and Kubernetes access.

Quick start: agentscan`,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Resolve effective --fail-on: CLI flag → config fail_on → built-in default "high".
			// cmd.Flags().Changed detects whether the user explicitly passed --fail-on.
			if !cmd.Flags().Changed("fail-on") {
				cfg, err := config.Load()
				if err != nil {
					fmt.Fprintf(os.Stderr, "agentscan: warning: could not load config: %v\n", err) //nolint:errcheck // stderr write failure is unrecoverable
				}
				if cfg.FailOn != "" {
					flags.failOn = cfg.FailOn
				} else {
					flags.failOn = "high" // built-in default
				}
			}
			return runScan(flags, runner, cmd.OutOrStdout())
		},
	}

	root.Flags().BoolVar(&flags.jsonOutput, "json", false, "Output results as JSON")
	root.Flags().BoolVar(&flags.markdown, "markdown", false, "Output results as Markdown")
	root.Flags().BoolVar(&flags.ci, "ci", false, "Exit 1 if any finding meets or exceeds the --fail-on severity")
	root.Flags().StringVar(&flags.failOn, "fail-on", "", "Minimum severity that triggers CI failure (low|moderate|high|critical); default: high")

	root.AddCommand(newVersionCmd(info))
	return root
}

func newVersionCmd(info BuildInfo) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "agentscan %s (commit %s, built %s)\n", info.Version, info.Commit, info.Date) //nolint:errcheck // stdout write failure is unrecoverable
		},
	}
}

// parseSeverity validates and returns the Severity for a --fail-on string value.
// Input is case-insensitive: "high", "HIGH", and "High" are all accepted.
func parseSeverity(s string) (models.Severity, error) {
	upper := models.Severity(strings.ToUpper(s))
	for _, sev := range validSeverities {
		if upper == sev {
			return sev, nil
		}
	}
	return "", fmt.Errorf("--fail-on must be one of low|moderate|high|critical, got %q", s)
}

// severityRank returns the numeric rank of a severity (higher = more severe).
// UNCERTAIN is not rankable for CI purposes and returns -1.
func severityRank(s models.Severity) int {
	switch s {
	case models.SeverityLow:
		return 1
	case models.SeverityModerate:
		return 2
	case models.SeverityHigh:
		return 3
	case models.SeverityCritical:
		return 4
	default:
		return -1 // UNCERTAIN: not ranked for CI
	}
}

func runScan(flags *scanFlags, runner ScanRunner, out io.Writer) error {
	// Validate mutually exclusive flags.
	if flags.jsonOutput && flags.markdown {
		return fmt.Errorf("--json and --markdown are mutually exclusive")
	}

	threshold, err := parseSeverity(flags.failOn)
	if err != nil {
		return err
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

	// CI exit code logic: fail if any finding is at or above the threshold severity.
	// UNCERTAIN findings never trigger CI failure regardless of --fail-on.
	if flags.ci {
		thresholdRank := severityRank(threshold)
		for _, result := range report.ScanResults {
			for _, f := range result.Findings {
				if rank := severityRank(f.Severity); rank >= thresholdRank {
					return ErrCIThresholdExceeded
				}
			}
		}
	}

	return nil
}
