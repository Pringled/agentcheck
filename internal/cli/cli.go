// Package cli wires up the agentguard command hierarchy using cobra.
package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/Pringled/agentguard-go/internal/models"
	"github.com/Pringled/agentguard-go/internal/orchestrator"
	"github.com/Pringled/agentguard-go/internal/output"
	"github.com/Pringled/agentguard-go/internal/scanner"
	"github.com/Pringled/agentguard-go/internal/scanners"
)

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

// NewRootCmd returns the root cobra command for agentguard.
func NewRootCmd(info BuildInfo) *cobra.Command {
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
	root.AddCommand(newScanCmd())
	root.AddCommand(newVersionCmd(info))
	return root
}

func newVersionCmd(info BuildInfo) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("agentguard %s (commit %s, built %s)\n", info.Version, info.Commit, info.Date)
		},
	}
}

func newScanCmd() *cobra.Command {
	flags := &scanFlags{}
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan the current shell environment for AI agent risk",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(flags)
		},
	}
	cmd.Flags().BoolVar(&flags.jsonOutput, "json", false, "Output results as JSON")
	cmd.Flags().BoolVar(&flags.markdown, "markdown", false, "Output results as Markdown")
	cmd.Flags().BoolVar(&flags.ci, "ci", false, "Exit 1 if any risk score is at or above the fail-on threshold")
	cmd.Flags().Float64Var(&flags.failOn, "fail-on", 3.0, "Minimum score (0–10) that triggers CI failure (used with --ci)")
	return cmd
}

func runScan(flags *scanFlags) error {
	// Validate mutually exclusive flags.
	if flags.jsonOutput && flags.markdown {
		return fmt.Errorf("--json and --markdown are mutually exclusive")
	}
	if flags.failOn < 0 || flags.failOn > 10 {
		return fmt.Errorf("--fail-on must be between 0 and 10, got %.1f", flags.failOn)
	}

	// Build the scanner list.
	allScanners := []scanner.Scanner{
		scanners.NewAPIKeyScanner(),
		scanners.NewAWSScanner(),
		scanners.NewAzureScanner(),
		scanners.NewGCPScanner(),
		scanners.NewLocalScanner(),
	}

	// Run all scanners concurrently.
	report := orchestrator.New(allScanners).Run()

	// Render output.
	switch {
	case flags.jsonOutput:
		if err := (output.JSONFormatter{}).Render(report); err != nil {
			return fmt.Errorf("error writing JSON: %w", err)
		}
	case flags.markdown:
		(output.MarkdownFormatter{}).Render(report)
	default:
		(output.TableFormatter{}).Render(report)
	}

	// CI exit code logic: exit 1 if any score >= fail-on threshold.
	// os.Exit is intentional here — this is a non-error signal to the calling shell.
	if flags.ci {
		for _, s := range []*models.RiskScore{report.Financial, report.Mutation, report.SecretExposure} {
			if s != nil && s.Score >= flags.failOn {
				os.Exit(1)
			}
		}
	}

	return nil
}
