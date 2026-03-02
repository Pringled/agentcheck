package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/Pringled/agentscan/internal/config"
	"github.com/Pringled/agentscan/internal/models"
)

// credentialFile pairs a path (supporting ~ expansion) with a human-readable label.
type credentialFile struct {
	path  string
	label string
}

// credentialFiles is the list of credential files/dirs to check.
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
// It reports key names and file paths only; never values or file contents.
// It never returns skipped=true.
type APIKeyScanner struct {
	Base
	// HomeDir allows tests to override the home directory without touching the real filesystem.
	// Leave empty to use os.UserHomeDir().
	HomeDir string
	// ExtraEnvKeys lists additional environment variable names to flag as high-risk.
	// These are checked in addition to the built-in HighRiskEnvKeys set.
	ExtraEnvKeys []string
	// ExtraCredentialFiles lists additional credential files or directories to check.
	// These are checked in addition to the built-in credentialFiles list.
	ExtraCredentialFiles []config.CredentialFile
}

// NewAPIKeyScanner creates a new APIKeyScanner with default settings.
func NewAPIKeyScanner() *APIKeyScanner {
	return &APIKeyScanner{Base: NewBase()}
}

// NewAPIKeyScannerWithConfig creates a new APIKeyScanner populated with user-config extras.
func NewAPIKeyScannerWithConfig(cfg config.Config) *APIKeyScanner {
	return &APIKeyScanner{
		Base:                 NewBase(),
		ExtraEnvKeys:         cfg.ExtraEnvKeys,
		ExtraCredentialFiles: cfg.ExtraCredentialFiles,
	}
}

// Name returns the canonical scanner ID.
func (s *APIKeyScanner) Name() string { return "api_keys" }

// Scan detects high-risk API keys in env vars and credential file presence.
// Implements Scanner. Never returns skipped=true.
func (s *APIKeyScanner) Scan() models.ScanResult {
	var findings []models.Finding
	findings = append(findings, s.scanEnvKeys()...)
	findings = append(findings, s.scanCredentialFiles()...)
	return models.ScanResult{
		ScannerName: "api_keys",
		Findings:    findings,
	}
}

// scanEnvKeys checks built-in and extra environment variable key names for presence.
// Key names only are reported; values are never read or stored.
func (s *APIKeyScanner) scanEnvKeys() []models.Finding {
	var findings []models.Finding

	// KEYS-01: Built-in high-risk env vars (sorted for deterministic output).
	keys := make([]string, 0, len(HighRiskEnvKeys))
	for k := range HighRiskEnvKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if val := os.Getenv(key); val != "" {
			_ = val // value is intentionally discarded; presence only
			findings = append(findings, envKeyFinding(key))
		}
	}

	// Extra env keys from user config (sorted for deterministic output).
	// Skip any that are already in the built-in set or seen earlier in the extras
	// list to avoid duplicate findings.
	if len(s.ExtraEnvKeys) > 0 {
		seenExtra := make(map[string]bool, len(s.ExtraEnvKeys))
		extraKeys := make([]string, len(s.ExtraEnvKeys))
		copy(extraKeys, s.ExtraEnvKeys)
		sort.Strings(extraKeys)
		for _, key := range extraKeys {
			if HighRiskEnvKeys[key] || seenExtra[key] {
				continue // already covered by built-in check or earlier extra
			}
			seenExtra[key] = true
			if val := os.Getenv(key); val != "" {
				_ = val // value is intentionally discarded; presence only
				findings = append(findings, envKeyFinding(key))
			}
		}
	}

	return findings
}

// scanCredentialFiles checks built-in and extra credential file paths for existence.
// File paths only are reported; file contents are never read or stored.
func (s *APIKeyScanner) scanCredentialFiles() []models.Finding {
	var findings []models.Finding

	// KEYS-02: Built-in credential files.
	// If home directory cannot be resolved, skip all ~-based paths to avoid
	// scanning incorrect root-relative paths (e.g. /.aws/credentials).
	homeDir := s.resolveHomeDir()
	for _, cf := range credentialFiles {
		if homeDir == "" && len(cf.path) > 0 && cf.path[0] == '~' {
			continue
		}
		expanded := expandHome(cf.path, homeDir)
		if fileExists(expanded) {
			findings = append(findings, models.Finding{
				Scanner:     "api_keys",
				Resource:    expanded, // path only, never file contents
				Severity:    models.SeverityModerate,
				Description: fmt.Sprintf("An AI agent running in this shell can read %s at %s.", cf.label, expanded),
			})
		}
	}

	// Extra credential files from user config.
	// Deduplicate by expanded path to avoid reporting the same file twice.
	seenExtraPath := make(map[string]bool, len(s.ExtraCredentialFiles))
	for _, cf := range s.ExtraCredentialFiles {
		if homeDir == "" && len(cf.Path) > 0 && cf.Path[0] == '~' {
			continue
		}
		expanded := expandHome(cf.Path, homeDir)
		if seenExtraPath[expanded] {
			continue // duplicate path in extras list
		}
		seenExtraPath[expanded] = true
		if fileExists(expanded) {
			findings = append(findings, models.Finding{
				Scanner:     "api_keys",
				Resource:    expanded, // path only, never file contents
				Severity:    models.SeverityModerate,
				Description: fmt.Sprintf("An AI agent running in this shell can read %s at %s.", cf.Label, expanded),
			})
		}
	}

	return findings
}

// envKeyFinding builds a HIGH severity finding for a detected environment variable key.
func envKeyFinding(key string) models.Finding {
	return models.Finding{
		Scanner:  "api_keys",
		Resource: key, // key name only, never the value
		Severity: models.SeverityHigh,
		Description: fmt.Sprintf(
			"An AI agent running in this shell has access to %s. "+
				"This key can be used to make authenticated API calls.", key),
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
