// Package config loads optional user configuration from an .agentscan.yaml file.
package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Config holds the (optional) user configuration loaded from .agentscan.yaml.
// All fields are optional; missing fields use zero values (no overrides).
type Config struct {
	// FailOn sets the default CI failure threshold when --fail-on is not passed on the CLI.
	// Accepted values: low | moderate | high | critical (case-insensitive).
	// CLI flag --fail-on always takes precedence over this value.
	FailOn string `yaml:"fail_on"`

	// ExtraEnvKeys lists additional environment variable names to flag as high-risk.
	// These are appended to the built-in HighRiskEnvKeys set; built-ins cannot be removed.
	ExtraEnvKeys []string `yaml:"extra_env_keys"`

	// ExtraCredentialFiles lists additional credential files or directories to check for presence.
	// Paths support ~ for home directory. These are appended to the built-in list.
	ExtraCredentialFiles []CredentialFile `yaml:"extra_credential_files"`

	// ExtraToolChecks lists additional CLI tool checks to run.
	// These are appended to the built-in simpleToolChecks list.
	ExtraToolChecks []ToolCheck `yaml:"extra_tool_checks"`
}

// CredentialFile pairs a path (supporting ~ expansion) with a human-readable label.
type CredentialFile struct {
	Path  string `yaml:"path"`
	Label string `yaml:"label"`
}

// ToolCheck describes a single CLI tool check: run Cmd and produce a finding on rc==0.
type ToolCheck struct {
	Cmd         []string `yaml:"cmd"`
	Resource    string   `yaml:"resource"`
	Severity    string   `yaml:"severity"`
	Description string   `yaml:"description"`
}

// Load searches for a config file and parses it. It checks, in order:
//  1. The path given by $AGENTSCAN_CONFIG (if set, the file must exist).
//  2. .agentscan.yaml in the current working directory.
//  3. .agentscan.yaml in the user's home directory.
//
// Returns a zero-value Config and nil error when no config file is found.
// Returns an error if a file was found but could not be parsed.
func Load() (Config, error) {
	return LoadWithEnv(os.Getenv, os.Getwd, os.UserHomeDir)
}

// LoadWithEnv is the testable core of Load. Callers inject the three OS functions.
func LoadWithEnv(
	getenv func(string) string,
	getwd func() (string, error),
	userHomeDir func() (string, error),
) (Config, error) {
	// 1. Explicit env var override — file must exist.
	if p := getenv("AGENTSCAN_CONFIG"); p != "" {
		return LoadFrom(p)
	}

	// 2. .agentscan.yaml in the current working directory.
	if cwd, err := getwd(); err == nil {
		p := filepath.Join(cwd, ".agentscan.yaml")
		if fileExists(p) {
			return LoadFrom(p)
		}
	}

	// 3. .agentscan.yaml in the user's home directory.
	if home, err := userHomeDir(); err == nil {
		p := filepath.Join(home, ".agentscan.yaml")
		if fileExists(p) {
			return LoadFrom(p)
		}
	}

	// No file found: return zero-value config (no error).
	return Config{}, nil
}

// LoadFrom parses the config file at path and returns the resulting Config.
// Returns an error if the file cannot be read or contains invalid YAML.
func LoadFrom(path string) (Config, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path comes from trusted sources (env var or well-known locations)
	if err != nil {
		return Config{}, fmt.Errorf("agentscan: reading config %q: %w", path, err)
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(false) // lenient: unknown fields are ignored, not an error

	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("agentscan: parsing config %q: %w", path, err)
	}
	return cfg, nil
}

// fileExists reports whether path exists (file or directory).
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
