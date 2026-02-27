// Command agentguard is the entry point for the AgentGuard CLI.
package main

import (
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
		os.Exit(1)
	}
}
