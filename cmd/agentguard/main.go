// Command agentguard is the entry point for the AgentGuard CLI.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/Pringled/agentguard-go/internal/cli"
)

// These are set at build time via -ldflags (see .goreleaser.yml and Makefile).
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	root := cli.NewRootCmd(cli.BuildInfo{
		Version: version,
		Commit:  commit,
		Date:    date,
	})
	if err := root.Execute(); err != nil {
		if !errors.Is(err, cli.ErrCIThresholdExceeded) {
			// Scan cmd has SilenceErrors set so cobra won't print this; do it ourselves.
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		}
		// ErrCIThresholdExceeded is a silent, expected exit — output already rendered.
		os.Exit(1)
	}
}
