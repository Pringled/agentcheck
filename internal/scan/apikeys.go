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
	// AI / ML providers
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
	regexp.MustCompile(`(?i)OPENROUTER`),
	regexp.MustCompile(`(?i)FIREWORKS`),
	regexp.MustCompile(`(?i)DEEPSEEK`),
	regexp.MustCompile(`(?i)PERPLEXITY`),
	regexp.MustCompile(`(?i)CEREBRAS`),
	regexp.MustCompile(`(?i)XAI`),
	regexp.MustCompile(`(?i)ASSEMBLYAI`),
	regexp.MustCompile(`(?i)AI21`),
	regexp.MustCompile(`(?i)NVIDIA_NIM`),
	// Secrets managers
	regexp.MustCompile(`(?i)DOPPLER`),
	// Google AI (Gemini, Vertex AI, PaLM)
	regexp.MustCompile(`(?i)GEMINI`),
	regexp.MustCompile(`(?i)VERTEX`),
	regexp.MustCompile(`(?i)(^|_)PALM_`), // (^|_) avoids NAPALM_MODE while matching MY_PALM_KEY
	// AWS AI
	regexp.MustCompile(`(?i)BEDROCK`),
	// Azure AI
	regexp.MustCompile(`(?i)AZURE_OPENAI`),
	regexp.MustCompile(`(?i)AZURE_COGNITIVE`),
	// Payment providers
	regexp.MustCompile(`(?i)STRIPE`),
	regexp.MustCompile(`(?i)BRAINTREE`),
	regexp.MustCompile(`(?i)PAYPAL`),
	regexp.MustCompile(`(?i)SQUARE`),
	// Communication / messaging
	regexp.MustCompile(`(?i)TWILIO`),
	regexp.MustCompile(`(?i)SENDGRID`),
	regexp.MustCompile(`(?i)MAILGUN`),
	regexp.MustCompile(`(?i)RESEND`),
	regexp.MustCompile(`(?i)POSTMARK`),
	regexp.MustCompile(`(?i)SPARKPOST`),
	regexp.MustCompile(`(?i)SLACK`),
	regexp.MustCompile(`(?i)DISCORD`),
	// Auth / identity
	regexp.MustCompile(`(?i)OKTA`),
	regexp.MustCompile(`(?i)AUTH0`),
	// Observability
	regexp.MustCompile(`(?i)DATADOG`),
	regexp.MustCompile(`(?i)SENTRY`),
	// Cloud / hosting platforms
	regexp.MustCompile(`(?i)VERCEL`),
	regexp.MustCompile(`(?i)NETLIFY`),
	regexp.MustCompile(`(?i)CLOUDFLARE`),
	regexp.MustCompile(`(?i)HEROKU`),
	regexp.MustCompile(`(?i)RAILWAY`),
	regexp.MustCompile(`(?i)(^|_)FLY_`), // (^|_) avoids BUTTERFLY_KEY, FLYWEIGHT_INDEX while matching MY_FLY_TOKEN
	// Source control
	regexp.MustCompile(`(?i)GITHUB`),
	regexp.MustCompile(`(?i)GITLAB`),
	regexp.MustCompile(`(?i)BITBUCKET`),
	// Productivity / project tools (common in agent contexts)
	regexp.MustCompile(`(?i)(^|_)LINEAR_`), // (^|_) avoids BILINEAR_FILTER while still matching MY_LINEAR_TOKEN
	regexp.MustCompile(`(?i)NOTION`),
	regexp.MustCompile(`(?i)AIRTABLE`),
	// Database-as-a-service (API keys / connection tokens)
	regexp.MustCompile(`(?i)SUPABASE`),
	regexp.MustCompile(`(?i)(^|_)NEON_`), // (^|_) avoids ANEMONE_CONFIG, NEONLIGHTS_COLOR while matching MY_NEON_KEY
	regexp.MustCompile(`(?i)PLANETSCALE`),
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
	severity    models.Severity // HIGH for provider-specific prefixes; UNCERTAIN for ambiguous ones
	providerTag string          // used to build description, e.g. "OpenAI project"
}

// valuePatterns lists known API key formats identified by a distinctive prefix and exact total length.
var valuePatterns = []valuePattern{
	// OpenAI — more-specific prefixes listed first so they match before the generic sk- entry.
	{prefix: "sk-proj-", totalLen: 56, severity: models.SeverityHigh, providerTag: "OpenAI project"},
	{prefix: "sk-admin-", totalLen: 57, severity: models.SeverityHigh, providerTag: "OpenAI admin"},
	// sk- is shared by many tools (OpenAI legacy, LangChain proxies, self-hosted LLMs, …).
	// Flag as UNCERTAIN so the user can confirm the actual provider via the variable name.
	{prefix: "sk-", totalLen: 51, severity: models.SeverityUncertain, providerTag: "possible OpenAI legacy or other sk- key"},
	// Anthropic — prefix is distinctive enough for HIGH confidence.
	{prefix: "sk-ant-", totalLen: 108, severity: models.SeverityHigh, providerTag: "Anthropic"},
	// Stripe — underscore separator makes these provider-specific.
	{prefix: "sk_live_", totalLen: 55, severity: models.SeverityHigh, providerTag: "Stripe live secret"},
	{prefix: "sk_test_", totalLen: 55, severity: models.SeverityHigh, providerTag: "Stripe test secret"},
	{prefix: "rk_live_", totalLen: 55, severity: models.SeverityHigh, providerTag: "Stripe live restricted"},
	{prefix: "rk_test_", totalLen: 55, severity: models.SeverityHigh, providerTag: "Stripe test restricted"},
	// GitLab — glpat- + 20 random chars = 26 total.
	{prefix: "glpat-", totalLen: 26, severity: models.SeverityHigh, providerTag: "GitLab personal access token"},
	// npm granular access token — npm_ + 36 hex chars = 40 total.
	{prefix: "npm_", totalLen: 40, severity: models.SeverityHigh, providerTag: "npm access token"},
	// Groq — gsk_ prefix confirmed in Groq docs.
	{prefix: "gsk_", totalLen: 56, severity: models.SeverityHigh, providerTag: "Groq"},
	// Twilio API key SID — SK + 32 hex chars = 34 total.
	// SeverityUncertain: the SK prefix is too broad (any 34-char string starting with SK
	// would match); we don't validate the hex charset, so false positives are likely.
	{prefix: "SK", totalLen: 34, severity: models.SeverityUncertain, providerTag: "Twilio API key SID"},
	// SendGrid — SG. + 22 + . + 43 = 69 total (with the dots).
	{prefix: "SG.", totalLen: 69, severity: models.SeverityHigh, providerTag: "SendGrid"},
	// HuggingFace
	{prefix: "hf_", totalLen: 37, severity: models.SeverityHigh, providerTag: "HuggingFace"},
	// GitHub tokens — all provider-specific prefixes.
	{prefix: "ghp_", totalLen: 40, severity: models.SeverityHigh, providerTag: "GitHub classic PAT"},
	{prefix: "github_pat_", totalLen: 93, severity: models.SeverityHigh, providerTag: "GitHub fine-grained PAT"},
	{prefix: "gho_", totalLen: 40, severity: models.SeverityHigh, providerTag: "GitHub OAuth token"},
	{prefix: "ghu_", totalLen: 40, severity: models.SeverityHigh, providerTag: "GitHub user token"},
	{prefix: "ghs_", totalLen: 40, severity: models.SeverityHigh, providerTag: "GitHub app installation token"},
	{prefix: "ghr_", totalLen: 40, severity: models.SeverityHigh, providerTag: "GitHub refresh token"},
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
// Key names and file paths only are reported in findings; values and file contents are never emitted.
// Exception: scanValuePatterns transiently reads env var values solely for prefix+length pattern
// matching; values are discarded immediately and never stored in findings, logs, or any
// data structure. See scanValuePatterns for the full security contract.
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
	// seenEnvNames is shared across all three env-scanning passes so that any variable
	// claimed by an earlier pass is not re-reported by a later one. Order:
	//   1. scanEnvKeys  — exact-match built-in + user-configured extra keys
	//   2. scanNameRegex — name-pattern heuristics (MY_OPENAI_KEY etc.)
	//   3. scanValuePatterns — prefix+length value matching
	// A variable in ExtraEnvKeys that also matches a nameRegex pattern therefore produces
	// exactly one finding (from scanEnvKeys, the highest-priority pass).
	seenEnvNames := make(map[string]bool)
	findings = append(findings, s.scanEnvKeys(seenEnvNames)...)
	findings = append(findings, s.scanNameRegex(seenEnvNames)...)
	findings = append(findings, s.scanValuePatterns(seenEnvNames)...)
	findings = append(findings, s.scanCredentialFiles()...)
	return models.ScanResult{
		ScannerName: "api_keys",
		Findings:    findings,
	}
}

// scanEnvKeys checks built-in and extra environment variable key names for presence.
// Key names only are reported; values are never read or stored.
// seenEnvNames is the shared cross-pass dedup set; matched names are added to it so
// that scanNameRegex and scanValuePatterns will skip variables already claimed here.
func (s *APIKeyScanner) scanEnvKeys(seenEnvNames map[string]bool) []models.Finding {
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
			seenEnvNames[key] = true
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
			if HighRiskEnvKeys[key] || seenExtra[key] || seenEnvNames[key] {
				continue // already covered by built-in check, earlier extra, or another pass
			}
			seenExtra[key] = true
			if val := os.Getenv(key); val != "" {
				_ = val // value is intentionally discarded; presence only
				seenEnvNames[key] = true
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
// seenEnvNames is the shared cross-pass dedup set; matched names are added to it.
func (s *APIKeyScanner) scanNameRegex(seenEnvNames map[string]bool) []models.Finding {
	var findings []models.Finding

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
		// Skip if already claimed by a prior pass or earlier in this pass.
		if seenEnvNames[name] {
			continue
		}

		for _, re := range nameRegexPatterns {
			if re.MatchString(name) {
				seenEnvNames[name] = true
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
// seenEnvNames is the shared cross-pass dedup set; names already claimed by scanNameRegex
// are skipped, and newly matched names are added.
func (s *APIKeyScanner) scanValuePatterns(seenEnvNames map[string]bool) []models.Finding {
	var findings []models.Finding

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
		// Skip if already claimed by scanNameRegex or an earlier iteration of this pass.
		if seenEnvNames[name] {
			continue
		}

		for _, p := range valuePatterns {
			if strings.HasPrefix(value, p.prefix) && len(value) == p.totalLen {
				seenEnvNames[name] = true
				findings = append(findings, models.Finding{
					Scanner:     "api_keys",
					Resource:    name, // env var NAME, never the value
					Severity:    p.severity,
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
	// seenPath is shared across built-in and extra loops so that an extra path
	// duplicating a built-in (e.g. ~/.netrc in both lists) produces only one finding.
	seenPath := make(map[string]bool)
	for _, cf := range credentialFiles {
		if homeDir == "" && len(cf.Path) > 0 && cf.Path[0] == '~' {
			continue
		}
		expanded := filepath.Clean(expandHome(cf.Path, homeDir))
		if seenPath[expanded] {
			continue
		}
		seenPath[expanded] = true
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
	for _, cf := range s.ExtraCredentialFiles {
		if homeDir == "" && len(cf.Path) > 0 && cf.Path[0] == '~' {
			continue
		}
		expanded := filepath.Clean(expandHome(cf.Path, homeDir))
		if seenPath[expanded] {
			continue // already reported by built-in or earlier extra
		}
		seenPath[expanded] = true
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
