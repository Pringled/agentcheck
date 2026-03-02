// Package config loads optional user configuration from an .agentscan.yaml file.
package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Source describes where a Config was loaded from.
// It controls which config fields are trusted for execution.
type Source int

const (
	// SourceNone means no config file was found; Config is zero-value.
	SourceNone Source = iota
	// SourceHome means the config came from ~/.agentscan.yaml (user-controlled).
	// All config fields, including extra_tool_checks, are trusted.
	SourceHome
	// SourceEnvOverride means $AGENTSCAN_CONFIG was set explicitly by the user.
	// All config fields, including extra_tool_checks, are trusted.
	SourceEnvOverride
	// SourceCwd means the config came from .agentscan.yaml in the current working directory.
	// extra_tool_checks is NOT trusted from this source — a hostile repo could execute
	// attacker-controlled commands when agentscan is run inside it.
	SourceCwd
)

// Trusted reports whether this source is trusted for executing extra_tool_checks.
// Only home-directory and explicit env-override configs are trusted.
func (s Source) Trusted() bool {
	return s == SourceHome || s == SourceEnvOverride
}

// LoadResult pairs a Config with the Source it was loaded from.
type LoadResult struct {
	Config Config
	Source Source
}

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
	// SECURITY: only honoured when the config comes from a trusted source (home directory or
	// $AGENTSCAN_CONFIG). CWD configs cannot execute tool checks to prevent a hostile repository
	// from running attacker-controlled commands when agentscan is invoked inside it.
	ExtraToolChecks []ToolCheck `yaml:"extra_tool_checks"`
}

// CredentialFile pairs a path (supporting ~ expansion) with a human-readable label.
type CredentialFile struct {
	Path  string `yaml:"path"`
	Label string `yaml:"label"`
}

// ToolCheck describes a single CLI tool check: run Cmd and produce a finding on rc==0.
// Cmd, Resource, and Description are required fields (validated on load).
// Severity is optional; if omitted the scanner defaults to MODERATE. Invalid values are rejected.
type ToolCheck struct {
	Cmd         []string `yaml:"cmd"`
	Resource    string   `yaml:"resource"`
	Severity    string   `yaml:"severity"`
	Description string   `yaml:"description"`
}

// validSeverities is the set of accepted severity values in config.
var validSeverities = map[string]bool{
	"low":      true,
	"moderate": true,
	"high":     true,
	"critical": true,
}

// Load searches for a config file and parses it. It checks, in order:
//  1. The path given by $AGENTSCAN_CONFIG (if set, the file must exist).
//  2. .agentscan.yaml in the current working directory.
//  3. .agentscan.yaml in the user's home directory.
//
// Returns SourceNone and a zero-value Config when no config file is found.
// Returns an error if a file was found but could not be parsed or is invalid.
func Load() (LoadResult, error) {
	return LoadWithEnv(os.Getenv, os.Getwd, os.UserHomeDir)
}

// LoadWithEnv is the testable core of Load. Callers inject the three OS functions.
func LoadWithEnv(
	getenv func(string) string,
	getwd func() (string, error),
	userHomeDir func() (string, error),
) (LoadResult, error) {
	// 1. Explicit env var override — file must exist. Trusted source.
	if p := getenv("AGENTSCAN_CONFIG"); p != "" {
		cfg, err := LoadFrom(p)
		if err != nil {
			return LoadResult{}, err
		}
		return LoadResult{Config: cfg, Source: SourceEnvOverride}, nil
	}

	// 2. .agentscan.yaml in the current working directory. NOT a trusted source for tool execution.
	if cwd, err := getwd(); err == nil {
		p := filepath.Join(cwd, ".agentscan.yaml")
		if fileExists(p) {
			cfg, err := LoadFrom(p)
			if err != nil {
				return LoadResult{}, err
			}
			return LoadResult{Config: cfg, Source: SourceCwd}, nil
		}
	}

	// 3. .agentscan.yaml in the user's home directory. Trusted source.
	if home, err := userHomeDir(); err == nil {
		p := filepath.Join(home, ".agentscan.yaml")
		if fileExists(p) {
			cfg, err := LoadFrom(p)
			if err != nil {
				return LoadResult{}, err
			}
			return LoadResult{Config: cfg, Source: SourceHome}, nil
		}
	}

	// No file found: return zero-value result (no error).
	return LoadResult{Source: SourceNone}, nil
}

// LoadFrom parses and validates the config file at path.
// Returns an error if the file cannot be read, contains invalid YAML,
// unknown fields, or fails validation.
func LoadFrom(path string) (Config, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path comes from trusted sources (env var or well-known locations)
	if err != nil {
		return Config{}, fmt.Errorf("agentscan: reading config %q: %w", path, err)
	}

	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true) // strict: unknown fields are an error, not silently ignored

	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("agentscan: parsing config %q: %w", path, err)
	}

	if err := validate(cfg, path); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

// validate checks semantic constraints on a loaded Config.
func validate(cfg Config, path string) error {
	if cfg.FailOn != "" && !validSeverities[strings.ToLower(cfg.FailOn)] {
		return fmt.Errorf("agentscan: config %q: fail_on must be one of low|moderate|high|critical, got %q", path, cfg.FailOn)
	}
	for i, tc := range cfg.ExtraToolChecks {
		if len(tc.Cmd) == 0 {
			return fmt.Errorf("agentscan: config %q: extra_tool_checks[%d]: cmd is required", path, i)
		}
		if tc.Resource == "" {
			return fmt.Errorf("agentscan: config %q: extra_tool_checks[%d]: resource is required", path, i)
		}
		if tc.Description == "" {
			return fmt.Errorf("agentscan: config %q: extra_tool_checks[%d]: description is required", path, i)
		}
		if tc.Severity != "" && !validSeverities[strings.ToLower(tc.Severity)] {
			return fmt.Errorf("agentscan: config %q: extra_tool_checks[%d]: severity must be one of low|moderate|high|critical, got %q", path, i, tc.Severity)
		}
	}
	return nil
}

// fileExists reports whether path exists (file or directory).
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
