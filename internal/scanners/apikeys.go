// Package scanners contains all AgentGuard environment scanners.
package scanners

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/Pringled/agentguard-go/internal/constants"
	"github.com/Pringled/agentguard-go/internal/models"
	"github.com/Pringled/agentguard-go/internal/scanner"
)

// credentialFile pairs a path (supporting ~ expansion) with a human-readable label.
type credentialFile struct {
	path  string
	label string
}

// credentialFiles is the exact list of credential files/dirs to check, matching the Python implementation.
var credentialFiles = []credentialFile{
	{"~/.config/gcloud/", "GCP application default credentials"},
	{"~/.aws/credentials", "AWS credentials file"},
	{"~/.netrc", "netrc credentials (may contain API tokens)"},
	{"~/.npmrc", "npm registry credentials (enables package publishing)"},
	{"~/.pypirc", "PyPI credentials (enables package publishing)"},
	{"~/.gem/credentials", "RubyGems credentials (enables package publishing)"},
	{"~/.config/heroku/netrc", "Heroku CLI credentials"},
	{"~/.fly/config.yml", "Fly.io CLI credentials"},
	{"~/.config/gh/hosts.yml", "GitHub CLI credentials"},
}

// APIKeyScanner scans for high-risk API keys in environment variables and credential config files.
// It reports key names and file paths only — never values or file contents.
// It never returns skipped=true.
type APIKeyScanner struct {
	scanner.Base
	// HomeDir allows tests to override the home directory without touching the real filesystem.
	// Leave empty to use os.UserHomeDir().
	HomeDir string
}

// NewAPIKeyScanner creates a new APIKeyScanner with default settings.
func NewAPIKeyScanner() *APIKeyScanner {
	return &APIKeyScanner{Base: scanner.NewBase()}
}

// Scan detects high-risk API keys in env vars and credential file presence.
// Implements scanner.Scanner.
func (s *APIKeyScanner) Scan() models.ScanResult {
	var findings []models.Finding

	// KEYS-01: Env var presence check — key name only, never the value.
	// Sort keys for deterministic output order.
	keys := make([]string, 0, len(constants.HighRiskEnvKeys))
	for k := range constants.HighRiskEnvKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, key := range keys {
		if val := os.Getenv(key); val != "" {
			_ = val // value is intentionally discarded — presence only
			findings = append(findings, models.Finding{
				Scanner:  "api_keys",
				Resource: key, // key name only, never the value
				Severity: models.SeverityHigh,
				Description: fmt.Sprintf(
					"An AI agent running in this shell has access to %s. "+
						"This key can be used to make authenticated API calls.", key),
			})
		}
	}

	// KEYS-02: Credential file/dir existence — path only, never file contents.
	// If home directory cannot be resolved, skip all ~-based credential file checks
	// to avoid scanning incorrect root-relative paths (e.g. /.aws/credentials).
	homeDir := s.resolveHomeDir()
	for _, cf := range credentialFiles {
		if homeDir == "" && len(cf.path) > 0 && cf.path[0] == '~' {
			continue
		}
		expanded := expandHome(cf.path, homeDir)
		if fileExists(expanded) {
			path := expanded
			findings = append(findings, models.Finding{
				Scanner:     "api_keys",
				Resource:    path, // path only, never file contents
				Severity:    models.SeverityModerate,
				Description: fmt.Sprintf("An AI agent running in this shell can read %s at %s.", cf.label, path),
			})
		}
	}

	return models.ScanResult{
		ScannerName: "api_keys",
		Findings:    findings,
	}
}

// resolveHomeDir returns the effective home directory for credential file expansion.
func (s *APIKeyScanner) resolveHomeDir() string {
	if s.HomeDir != "" {
		return s.HomeDir
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return home
}

// expandHome replaces a leading ~ with the given homeDir.
func expandHome(path, homeDir string) string {
	if len(path) == 0 {
		return path
	}
	if path[0] == '~' {
		return filepath.Join(homeDir, path[1:])
	}
	return path
}

// fileExists reports whether path exists (file or directory).
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
