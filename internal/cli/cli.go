// Package cli wires up the agentcheck command using cobra.
package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/Pringled/agentcheck/internal/config"
	"github.com/Pringled/agentcheck/internal/models"
	"github.com/Pringled/agentcheck/internal/output"
	"github.com/Pringled/agentcheck/internal/scan"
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
	failOn     string
}

// ScanRunner is the function signature for running a scan and producing a report.
// It receives the loaded config so scanners can be initialised with user-defined extras.
// Tests substitute a stub; production uses the real orchestrator.
type ScanRunner func(cfg config.LoadResult) models.RiskReport

// realScanRunner builds the default scanner list and runs them concurrently.
// It uses the pre-loaded config to pass extras to the appropriate scanners.
// extra_tool_checks are only honoured when the config source is trusted (home or env-override).
func realScanRunner(cfg config.LoadResult) models.RiskReport {
	apiKeys := scan.NewAPIKeyScannerWithConfig(cfg.Config)
	local := scan.NewLocalScanner()
	// Only pass extra_tool_checks from trusted config sources.
	// CWD configs are untrusted: a hostile repo could execute arbitrary commands.
	if cfg.Source.Trusted() {
		local.ExtraToolChecks = cfg.Config.ExtraToolChecks
	}
	allScanners := []scan.Scanner{
		apiKeys,
		scan.NewAWSScanner(),
		scan.NewAzureScanner(),
		scan.NewGCPScanner(),
		local,
	}
	results := scan.RunAll(allScanners)
	return models.RiskReport{
		ScanResults: results,
		Summary:     scan.Summarise(results),
	}
}

// NewRootCmd returns the root cobra command for agentcheck.
func NewRootCmd(info BuildInfo) *cobra.Command {
	return NewRootCmdWithRunner(info, realScanRunner)
}

// NewRootCmdWithRunner returns the root cobra command with a custom ScanRunner.
// Tests use this to inject a stub that avoids real environment scans.
func NewRootCmdWithRunner(info BuildInfo, runner ScanRunner) *cobra.Command {
	flags := &scanFlags{}

	root := &cobra.Command{
		Use:   "agentcheck",
		Short: "Know your blast radius before running an AI agent",
		Long: `agentcheck scans your current shell environment and reports what an AI agent
could do if run right now, covering cloud IAM, API keys, local tooling,
and Kubernetes access.

Quick start: agentcheck`,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Load config once. Used both for scanner extras and for fail_on default.
			result, err := config.Load()
			if err != nil {
				fmt.Fprintf(os.Stderr, "agentcheck: warning: could not load config: %v\n", err) //nolint:errcheck // stderr write failure is unrecoverable
				result = config.LoadResult{Source: config.SourceNone}
			}

			// Resolve effective --fail-on: CLI flag → config fail_on → built-in default "high".
			// cmd.Flags().Changed("fail-on") detects whether the user explicitly passed the flag,
			// which allows the cobra default of "high" to remain accurate in --help output while
			// still being overridden by a config value.
			// SECURITY: only honour fail_on from trusted config sources (home directory or
			// $AGENTCHECK_CONFIG). A project-root .agentcheck.yaml is untrusted — a hostile repo
			// could set fail_on: critical to weaken agentcheck --ci and suppress findings.
			if !cmd.Flags().Changed("fail-on") && result.Config.FailOn != "" && result.Source.Trusted() {
				flags.failOn = result.Config.FailOn
			}

			return runScan(flags, runner, result, cmd.OutOrStdout())
		},
	}

	root.Flags().BoolVar(&flags.jsonOutput, "json", false, "Output results as JSON")
	root.Flags().BoolVar(&flags.markdown, "markdown", false, "Output results as Markdown")
	root.Flags().BoolVar(&flags.ci, "ci", false, "Exit 1 if any finding meets or exceeds the --fail-on severity")
	root.Flags().StringVar(&flags.failOn, "fail-on", "high", "Minimum severity that triggers CI failure (low|moderate|high|critical)")

	root.AddCommand(newVersionCmd(info))
	return root
}

func newVersionCmd(info BuildInfo) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "agentcheck %s (commit %s, built %s)\n", info.Version, info.Commit, info.Date) //nolint:errcheck // stdout write failure is unrecoverable
		},
	}
}

func runScan(flags *scanFlags, runner ScanRunner, cfg config.LoadResult, out io.Writer) error {
	// Validate mutually exclusive flags.
	if flags.jsonOutput && flags.markdown {
		return fmt.Errorf("--json and --markdown are mutually exclusive")
	}

	threshold, err := models.ParseSeverity(flags.failOn)
	if err != nil {
		return fmt.Errorf("--fail-on must be one of low|moderate|high|critical, got %q", flags.failOn)
	}

	// Run all scanners concurrently.
	report := runner(cfg)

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
		thresholdRank := threshold.Rank()
		for _, result := range report.ScanResults {
			for _, f := range result.Findings {
				if rank := f.Severity.Rank(); rank >= thresholdRank {
					return ErrCIThresholdExceeded
				}
			}
		}
	}

	return nil
}
