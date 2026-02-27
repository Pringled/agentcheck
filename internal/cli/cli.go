// Package cli wires up the agentguard command hierarchy using cobra.
package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

// scanFlags holds the parsed CLI flags for the scan subcommand.
type scanFlags struct {
	jsonOutput bool
	markdown   bool
	ci         bool
	failOn     float64
}

// NewRootCmd builds and returns the root cobra command.
func NewRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "agentguard",
		Short: "Know your blast radius before running an AI agent",
		Long: `AgentGuard scans your current shell environment and reports what an AI agent
could do if run right now — cloud IAM exposure, API keys, Kubernetes access, and more.`,
		// Print help when called with no subcommand
		RunE: func(cmd *cobra.Command, args []string) error {
			return cmd.Help()
		},
	}

	root.AddCommand(newScanCmd())
	return root
}

// newScanCmd builds the 'scan' subcommand.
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

// runScan is the main scan execution function. It validates flags, runs all scanners,
// scores results, and writes output in the requested format.
func runScan(flags *scanFlags) error {
	// Validate mutual exclusion: --json and --markdown cannot both be set
	if flags.jsonOutput && flags.markdown {
		fmt.Fprintln(os.Stderr, "error: --json and --markdown are mutually exclusive")
		os.Exit(1)
	}

	// Validate --fail-on range
	if flags.failOn < 0 || flags.failOn > 10 {
		fmt.Fprintf(os.Stderr, "error: --fail-on must be between 0 and 10, got %.1f\n", flags.failOn)
		os.Exit(1)
	}

	// TODO(phase5): wire orchestrator, scorer, and formatters here
	fmt.Println("agentguard scan: scaffold complete — scanner logic coming in Phase 2")
	return nil
}
