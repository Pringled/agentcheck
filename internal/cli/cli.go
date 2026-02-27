// Package cli wires up the agentguard command hierarchy using cobra.
package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/Pringled/agentguard/internal/models"
	"github.com/Pringled/agentguard/internal/orchestrator"
	"github.com/Pringled/agentguard/internal/output"
	"github.com/Pringled/agentguard/internal/scanner"
	"github.com/Pringled/agentguard/internal/scanners"
)

type scanFlags struct {
	jsonOutput bool
	markdown   bool
	ci         bool
	failOn     float64
}

// NewRootCmd returns the root cobra command for agentguard.
func NewRootCmd() *cobra.Command {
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
	return root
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
		fmt.Fprintln(os.Stderr, "error: --json and --markdown are mutually exclusive")
		os.Exit(1)
	}
	if flags.failOn < 0 || flags.failOn > 10 {
		fmt.Fprintf(os.Stderr, "error: --fail-on must be between 0 and 10, got %.1f\n", flags.failOn)
		os.Exit(1)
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
			fmt.Fprintf(os.Stderr, "error writing JSON: %v\n", err)
			os.Exit(1)
		}
	case flags.markdown:
		(output.MarkdownFormatter{}).Render(report)
	default:
		(output.TableFormatter{}).Render(report)
	}

	// CI exit code logic: exit 1 if any score >= fail-on threshold.
	if flags.ci {
		for _, s := range []*models.RiskScore{report.Financial, report.Mutation, report.SecretExposure} {
			if s != nil && s.Score >= flags.failOn {
				os.Exit(1)
			}
		}
	}

	return nil
}
