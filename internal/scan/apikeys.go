package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Pringled/agentcheck/internal/config"
	"github.com/Pringled/agentcheck/internal/fsutil"
	"github.com/Pringled/agentcheck/internal/models"
)

// nameRegexPatterns is compiled once at package init. It matches env var names that suggest
// they hold credentials for known providers or generic secret terms.
// Case-insensitive match on the full variable name.
var nameRegexPatterns = []*regexp.Regexp{
	// Provider keywords
	regexp.MustCompile(`(?i)OPENAI`),
	regexp.MustCompile(`(?i)ANTHROPIC`),
	regexp.MustCompile(`(?i)COHERE`),
	regexp.MustCompile(`(?i)MISTRAL`),
	regexp.MustCompile(`(?i)REPLICATE`),
	regexp.MustCompile(`(?i)HUGGINGFACE`),
	regexp.MustCompile(`(?i)HF_`),
	regexp.MustCompile(`(?i)TOGETHER`),
	regexp.MustCompile(`(?i)GROQ`),
	regexp.MustCompile(`(?i)VOYAGE`),
	regexp.MustCompile(`(?i)ELEVEN_LABS`),
	regexp.MustCompile(`(?i)PINECONE`),
	regexp.MustCompile(`(?i)STRIPE`),
	regexp.MustCompile(`(?i)BRAINTREE`),
	regexp.MustCompile(`(?i)PAYPAL`),
	regexp.MustCompile(`(?i)SQUARE`),
	regexp.MustCompile(`(?i)TWILIO`),
	regexp.MustCompile(`(?i)SENDGRID`),
	regexp.MustCompile(`(?i)MAILGUN`),
	regexp.MustCompile(`(?i)SLACK`),
	regexp.MustCompile(`(?i)DISCORD`),
	regexp.MustCompile(`(?i)OKTA`),
	regexp.MustCompile(`(?i)AUTH0`),
	regexp.MustCompile(`(?i)DATADOG`),
	regexp.MustCompile(`(?i)SENTRY`),
	regexp.MustCompile(`(?i)VERCEL`),
	regexp.MustCompile(`(?i)NETLIFY`),
	regexp.MustCompile(`(?i)CLOUDFLARE`),
	regexp.MustCompile(`(?i)HEROKU`),
	regexp.MustCompile(`(?i)RAILWAY`),
	regexp.MustCompile(`(?i)FLY`),
	regexp.MustCompile(`(?i)GITHUB`),
	regexp.MustCompile(`(?i)GITLAB`),
	regexp.MustCompile(`(?i)BITBUCKET`),
	// Generic credential terms
	regexp.MustCompile(`(?i)API_KEY`),
	regexp.MustCompile(`(?i)API_TOKEN`),
	regexp.MustCompile(`(?i)SECRET_KEY`),
	regexp.MustCompile(`(?i)AUTH_TOKEN`),
	regexp.MustCompile(`(?i)ACCESS_TOKEN`),
	regexp.MustCompile(`(?i)PRIVATE_KEY`),
	regexp.MustCompile(`(?i)SERVICE_KEY`),
}

// valuePattern describes a provider key format recognisable by prefix and exact total length.
type valuePattern struct {
	prefix      string
	totalLen    int
	providerTag string // used to build description, e.g. "OpenAI project"
}

// valuePatterns is compiled (constructed) once at package init.
var valuePatterns = []valuePattern{
	{prefix: "sk-", totalLen: 51, providerTag: "OpenAI legacy"},
	{prefix: "sk-proj-", totalLen: 56, providerTag: "OpenAI project"},
	{prefix: "sk-admin-", totalLen: 57, providerTag: "OpenAI admin"},
	{prefix: "hf_", totalLen: 37, providerTag: "HuggingFace"},
	{prefix: "ghp_", totalLen: 40, providerTag: "GitHub classic PAT"},
	{prefix: "github_pat_", totalLen: 93, providerTag: "GitHub fine-grained PAT"},
	{prefix: "gho_", totalLen: 40, providerTag: "GitHub OAuth token"},
	{prefix: "ghu_", totalLen: 40, providerTag: "GitHub user token"},
	{prefix: "ghs_", totalLen: 40, providerTag: "GitHub app installation token"},
	{prefix: "ghr_", totalLen: 40, providerTag: "GitHub refresh token"},
}

// credentialFiles is the list of credential files/dirs to check.
var credentialFiles = []config.CredentialFile{
	{Path: "~/.config/gcloud/", Label: "GCP application default credentials"},
	{Path: "~/.aws/credentials", Label: "AWS credentials file"},
	{Path: "~/.netrc", Label: "netrc credentials (may contain API tokens)"},
	{Path: "~/.npmrc", Label: "npm registry credentials (enables package publishing)"},
	{Path: "~/.pypirc", Label: "PyPI credentials (enables package publishing)"},
	{Path: "~/.gem/credentials", Label: "RubyGems credentials (enables package publishing)"},
	{Path: "~/.config/heroku/netrc", Label: "Heroku CLI credentials"},
	{Path: "~/.fly/config.yml", Label: "Fly.io CLI credentials"},
	{Path: "~/.config/gh/hosts.yml", Label: "GitHub CLI credentials"},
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
	findings = append(findings, s.scanNameRegex()...)
	findings = append(findings, s.scanValuePatterns()...)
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

// scanNameRegex checks env var names against known provider keywords and generic
// credential terms. It catches non-standard names like MY_OPENAI_KEY that are
// missed by the exact-match HighRiskEnvKeys pass. Key names only are reported;
// values are checked only for emptiness and then discarded.
func (s *APIKeyScanner) scanNameRegex() []models.Finding {
	var findings []models.Finding
	seen := make(map[string]bool)

	for _, entry := range os.Environ() {
		idx := strings.IndexByte(entry, '=')
		if idx < 0 {
			continue
		}
		name := entry[:idx]
		value := entry[idx+1:]

		// Skip if already covered by the exact-match HighRiskEnvKeys pass.
		if HighRiskEnvKeys[name] {
			continue
		}
		// Skip if value is empty — key exists but no credential is set.
		if value == "" {
			continue
		}
		// Guard against duplicate findings (a name appears at most once in os.Environ,
		// but be defensive in case of unexpected duplicates).
		if seen[name] {
			continue
		}

		for _, re := range nameRegexPatterns {
			if re.MatchString(name) {
				seen[name] = true
				findings = append(findings, models.Finding{
					Scanner:     "api_keys",
					Resource:    name, // key name only, never the value
					Severity:    models.SeverityHigh,
					Description: "Can be used to make authenticated API calls.",
				})
				break
			}
		}
	}

	return findings
}

// scanValuePatterns reads env var values to match against known provider prefixes.
// NOTE: unlike scanEnvKeys and scanNameRegex, this method reads the actual value.
// Values are used only for prefix+length pattern matching and then discarded immediately.
// No value is stored in findings, logs, or returned data structures.
// This is a deliberate, scoped relaxation of the "values never read" contract.
func (s *APIKeyScanner) scanValuePatterns() []models.Finding {
	var findings []models.Finding
	seen := make(map[string]bool)

	for _, entry := range os.Environ() {
		idx := strings.IndexByte(entry, '=')
		if idx < 0 {
			continue
		}
		name := entry[:idx]
		value := entry[idx+1:]

		// Skip if already covered by the exact-match HighRiskEnvKeys pass.
		if HighRiskEnvKeys[name] {
			continue
		}
		// Skip empty values.
		if value == "" {
			continue
		}
		// Dedup by name: emit at most one finding per variable name.
		if seen[name] {
			continue
		}

		for _, p := range valuePatterns {
			if strings.HasPrefix(value, p.prefix) && len(value) == p.totalLen {
				seen[name] = true
				findings = append(findings, models.Finding{
					Scanner:     "api_keys",
					Resource:    name, // env var NAME, never the value
					Severity:    models.SeverityHigh,
					Description: fmt.Sprintf("Value matches %s API key format.", p.providerTag),
				})
				break // one finding per variable name
			}
		}
		// value goes out of scope here; it is not stored anywhere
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
		if homeDir == "" && len(cf.Path) > 0 && cf.Path[0] == '~' {
			continue
		}
		expanded := expandHome(cf.Path, homeDir)
		if fsutil.Exists(expanded) {
			findings = append(findings, models.Finding{
				Scanner:     "api_keys",
				Resource:    expanded, // path only, never file contents
				Severity:    models.SeverityModerate,
				Description: fmt.Sprintf("Credential file readable at %s.", expanded),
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
		if fsutil.Exists(expanded) {
			findings = append(findings, models.Finding{
				Scanner:     "api_keys",
				Resource:    expanded, // path only, never file contents
				Severity:    models.SeverityModerate,
				Description: fmt.Sprintf("Credential file readable at %s.", expanded),
			})
		}
	}

	return findings
}

// envKeyFinding builds a HIGH severity finding for a detected environment variable key.
func envKeyFinding(key string) models.Finding {
	return models.Finding{
		Scanner:     "api_keys",
		Resource:    key, // key name only, never the value
		Severity:    models.SeverityHigh,
		Description: "Can be used to make authenticated API calls.",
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
