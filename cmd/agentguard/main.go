// Command agentguard is the entry point for the AgentGuard CLI.
package main

import (
	"os"

	"github.com/Pringled/agentguard/internal/cli"
)

func main() {
	root := cli.NewRootCmd()
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}
