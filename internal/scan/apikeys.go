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

// HighRiskEnvKeys is the set of environment variable names that indicate
// high-value credentials are present in the shell. Values are NEVER read or logged;
// only the key name is used.
var HighRiskEnvKeys = map[string]bool{
	// AI / ML inference
	"OPENAI_API_KEY":       true,
	"ANTHROPIC_API_KEY":    true,
	"COHERE_API_KEY":       true,
	"MISTRAL_API_KEY":      true,
	"REPLICATE_API_KEY":    true,
	"HUGGINGFACE_TOKEN":    true,
	"HF_TOKEN":             true, // Hugging Face canonical short name (used by huggingface-hub)
	"TOGETHER_API_KEY":     true,
	"GROQ_API_KEY":         true,
	"VOYAGE_API_KEY":       true,
	"ELEVEN_LABS_API_KEY":  true,
	"PINECONE_API_KEY":     true,
	"STABILITY_API_KEY":    true, // Stability AI — pay-per-image generation
	"WANDB_API_KEY":        true, // Weights & Biases — model/experiment data
	"TAVILY_API_KEY":       true, // Tavily search — widely used in LangChain/LangGraph agents
	"LANGCHAIN_API_KEY":    true, // LangSmith tracing (LangChain ecosystem)
	"AZURE_OPENAI_API_KEY": true, // Azure OpenAI — distinct from service principal creds
	"FAL_KEY":              true, // fal.ai — GPU inference, financial risk
	"NVIDIA_API_KEY":       true, // NVIDIA NIM — enterprise GPU inference

	// Cloud: env-based credentials
	"AWS_ACCESS_KEY_ID":              true,
	"AWS_SECRET_ACCESS_KEY":          true,
	"AWS_SESSION_TOKEN":              true,
	"GOOGLE_APPLICATION_CREDENTIALS": true,
	"AZURE_CLIENT_SECRET":            true,
	"AZURE_CLIENT_ID":                true,
	"AZURE_TENANT_ID":                true,

	// Secrets managers (key to all other secrets)
	"VAULT_TOKEN":              true, // HashiCorp Vault — grants access to all managed secrets
	"OP_SERVICE_ACCOUNT_TOKEN": true, // 1Password Connect service account
	"OP_CONNECT_TOKEN":         true, // 1Password Connect API token
	"INFISICAL_TOKEN":          true, // Infisical secrets manager

	// Source control & CI/CD
	"GITHUB_TOKEN":           true,
	"GITLAB_TOKEN":           true,
	"BITBUCKET_APP_PASSWORD": true,
	"NPM_TOKEN":              true,
	"PYPI_API_TOKEN":         true,
	"CIRCLE_TOKEN":           true, // CircleCI — CI supply chain attack surface

	// Payment
	"STRIPE_SECRET_KEY":     true,
	"BRAINTREE_PRIVATE_KEY": true,
	"PAYPAL_CLIENT_SECRET":  true,
	"SQUARE_ACCESS_TOKEN":   true,
	"ADYEN_API_KEY":         true, // Adyen — enterprise e-commerce payments
	"RAZORPAY_KEY_SECRET":   true, // Razorpay — dominant in South/SE Asia
	"MOLLIE_API_KEY":        true, // Mollie — dominant in EU
	"PADDLE_API_KEY":        true, // Paddle — SaaS billing

	// Messaging & comms (can exfiltrate data or send spam at scale)
	"TWILIO_AUTH_TOKEN":  true,
	"SENDGRID_API_KEY":   true,
	"MAILGUN_API_KEY":    true,
	"SLACK_BOT_TOKEN":    true,
	"DISCORD_BOT_TOKEN":  true,
	"VONAGE_API_SECRET":  true, // Vonage/Nexmo — SMS/voice telephony
	"KLAVIYO_API_KEY":    true, // Klaviyo — e-commerce email, customer PII
	"MAILCHIMP_API_KEY":  true, // Mailchimp — customer lists, PII
	"CUSTOMERIO_API_KEY": true, // Customer.io — behavioral marketing, PII
	"BREVO_API_KEY":      true, // Brevo (Sendinblue) — EU email, PII

	// Identity & auth
	"OKTA_API_TOKEN":      true,
	"AUTH0_CLIENT_SECRET": true,
	"CLERK_SECRET_KEY":    true, // Clerk — popular Next.js auth, auth bypass risk
	"WORKOS_API_KEY":      true, // WorkOS — enterprise SSO

	// Observability
	"DATADOG_API_KEY":       true,
	"SENTRY_AUTH_TOKEN":     true,
	"NEW_RELIC_LICENSE_KEY": true, // New Relic — APM data, log exfil
	"NEW_RELIC_API_KEY":     true, // New Relic user/account API key
	"GRAFANA_API_KEY":       true, // Grafana Cloud
	"GRAFANA_TOKEN":         true, // Grafana Cloud access policy token
	"HONEYCOMB_API_KEY":     true, // Honeycomb — trace data

	// Cloud / hosting / IaC
	"VERCEL_TOKEN":          true,
	"NETLIFY_AUTH_TOKEN":    true,
	"CLOUDFLARE_API_TOKEN":  true,
	"HEROKU_API_KEY":        true,
	"RAILWAY_TOKEN":         true,
	"FLY_API_TOKEN":         true,
	"DIGITALOCEAN_TOKEN":    true, // DigitalOcean — full infra control
	"DO_API_TOKEN":          true, // DigitalOcean alternative env var name
	"LINODE_TOKEN":          true, // Linode/Akamai — full infra control
	"RENDER_API_KEY":        true, // Render — deploy platform access
	"PULUMI_ACCESS_TOKEN":   true, // Pulumi — IaC state = all infra secrets
	"TFE_TOKEN":             true, // Terraform Cloud — IaC state
	"CLOUDINARY_API_SECRET": true, // Cloudinary — media storage

	// Databases (connection strings often embed credentials)
	"DATABASE_URL":              true,
	"MONGODB_URI":               true,
	"REDIS_URL":                 true,
	"MONGODB_ATLAS_PRIVATE_KEY": true, // MongoDB Atlas admin API (separate from connection string)
	"TURSO_AUTH_TOKEN":          true, // Turso — SQLite-at-edge DB access
	"UPSTASH_REDIS_REST_TOKEN":  true, // Upstash — serverless Redis/Kafka
	"ELASTIC_API_KEY":           true, // Elasticsearch — data exfil risk
	"ELASTIC_CLOUD_API_KEY":     true, // Elastic Cloud management API

	// CRM / e-commerce / dev tools
	"ATLASSIAN_API_TOKEN":      true, // Atlassian/Jira — project data, PII
	"JIRA_API_TOKEN":           true, // Jira alternative env var
	"HUBSPOT_ACCESS_TOKEN":     true, // HubSpot CRM — customer PII + sales data
	"SALESFORCE_CLIENT_SECRET": true, // Salesforce — enterprise CRM
	"SHOPIFY_API_SECRET_KEY":   true, // Shopify — store orders, customer PII
	"ZENDESK_API_TOKEN":        true, // Zendesk — customer support PII
	"INTERCOM_ACCESS_TOKEN":    true, // Intercom — customer chat PII
	"SEGMENT_WRITE_KEY":        true, // Segment — all customer behavioral events
	"ALGOLIA_API_KEY":          true, // Algolia — search index admin access
}

// credentialSuffixRe matches env var names that contain a credential-related term.
// Provider name patterns require this suffix to avoid false positives on non-credential
// vars like GITHUB_WORKSPACE or OPENAI_BASE_URL.
var credentialSuffixRe = regexp.MustCompile(`(?i)(^|_)(KEY|TOKEN|SECRET|PASSWORD|CRED)(S?)(_|$)`)

// providerNamePatterns matches env var names containing a known provider keyword.
// These only produce a finding when the name also matches credentialSuffixRe.
var providerNamePatterns = []*regexp.Regexp{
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
	regexp.MustCompile(`(?i)(^|_)XAI_`), // (^|_) anchor avoids mid-word false positives
	regexp.MustCompile(`(?i)ASSEMBLYAI`),
	regexp.MustCompile(`(?i)AI21`),
	regexp.MustCompile(`(?i)NVIDIA_NIM`),
	regexp.MustCompile(`(?i)STABILITY`), // Stability AI — image generation
	regexp.MustCompile(`(?i)WANDB`),     // Weights & Biases — ML experiment tracking
	regexp.MustCompile(`(?i)TAVILY`),    // Tavily — AI search, common in agents
	regexp.MustCompile(`(?i)LANGCHAIN`), // LangSmith (LangChain tracing)
	regexp.MustCompile(`(?i)(^|_)FAL_`), // fal.ai — (^|_) anchor avoids mid-word false positives
	// Secrets managers
	regexp.MustCompile(`(?i)DOPPLER`),
	regexp.MustCompile(`(?i)VAULT`),     // HashiCorp Vault
	regexp.MustCompile(`(?i)INFISICAL`), // Infisical secrets manager
	// Google AI (Gemini, Vertex AI, PaLM)
	regexp.MustCompile(`(?i)GEMINI`),
	regexp.MustCompile(`(?i)VERTEX`),
	regexp.MustCompile(`(?i)(^|_)PALM_`), // (^|_) anchor avoids mid-word false positives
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
	regexp.MustCompile(`(?i)ADYEN`),    // Adyen — enterprise payments
	regexp.MustCompile(`(?i)RAZORPAY`), // Razorpay — dominant in South/SE Asia
	regexp.MustCompile(`(?i)MOLLIE`),   // Mollie — dominant in EU
	regexp.MustCompile(`(?i)PADDLE`),   // Paddle — SaaS subscription billing
	// Communication / messaging
	regexp.MustCompile(`(?i)TWILIO`),
	regexp.MustCompile(`(?i)SENDGRID`),
	regexp.MustCompile(`(?i)MAILGUN`),
	regexp.MustCompile(`(?i)RESEND`),
	regexp.MustCompile(`(?i)POSTMARK`),
	regexp.MustCompile(`(?i)SPARKPOST`),
	regexp.MustCompile(`(?i)SLACK`),
	regexp.MustCompile(`(?i)DISCORD`),
	regexp.MustCompile(`(?i)VONAGE`),     // Vonage/Nexmo — SMS/voice
	regexp.MustCompile(`(?i)KLAVIYO`),    // Klaviyo — e-commerce email
	regexp.MustCompile(`(?i)MAILCHIMP`),  // Mailchimp — customer lists
	regexp.MustCompile(`(?i)CUSTOMERIO`), // Customer.io — behavioral marketing
	regexp.MustCompile(`(?i)BREVO`),      // Brevo/Sendinblue — EU email
	// Auth / identity
	regexp.MustCompile(`(?i)OKTA`),
	regexp.MustCompile(`(?i)AUTH0`),
	regexp.MustCompile(`(?i)CLERK`),  // Clerk — popular Next.js auth
	regexp.MustCompile(`(?i)WORKOS`), // WorkOS — enterprise SSO
	// Observability
	regexp.MustCompile(`(?i)DATADOG`),
	regexp.MustCompile(`(?i)SENTRY`),
	regexp.MustCompile(`(?i)NEW_RELIC`), // New Relic — APM/log exfil
	regexp.MustCompile(`(?i)GRAFANA`),   // Grafana Cloud
	regexp.MustCompile(`(?i)HONEYCOMB`), // Honeycomb — observability
	// Cloud / hosting platforms
	regexp.MustCompile(`(?i)VERCEL`),
	regexp.MustCompile(`(?i)NETLIFY`),
	regexp.MustCompile(`(?i)CLOUDFLARE`),
	regexp.MustCompile(`(?i)HEROKU`),
	regexp.MustCompile(`(?i)RAILWAY`),
	regexp.MustCompile(`(?i)(^|_)FLY_`),    // (^|_) anchor avoids mid-word false positives
	regexp.MustCompile(`(?i)DIGITALOCEAN`), // DigitalOcean — full infra control
	regexp.MustCompile(`(?i)LINODE`),       // Linode/Akamai — full infra control
	regexp.MustCompile(`(?i)RENDER`),       // Render — deploy platform
	regexp.MustCompile(`(?i)PULUMI`),       // Pulumi — IaC state
	regexp.MustCompile(`(?i)CLOUDINARY`),   // Cloudinary — media storage
	// Source control
	regexp.MustCompile(`(?i)GITHUB`),
	regexp.MustCompile(`(?i)GITLAB`),
	regexp.MustCompile(`(?i)BITBUCKET`),
	regexp.MustCompile(`(?i)CIRCLECI`), // CircleCI — CI supply chain
	// Productivity / project tools
	regexp.MustCompile(`(?i)(^|_)LINEAR_`), // (^|_) anchor avoids mid-word false positives
	regexp.MustCompile(`(?i)NOTION`),
	regexp.MustCompile(`(?i)AIRTABLE`),
	regexp.MustCompile(`(?i)ATLASSIAN`),  // Atlassian/Jira — project data, PII
	regexp.MustCompile(`(?i)JIRA`),       // Jira
	regexp.MustCompile(`(?i)ZENDESK`),    // Zendesk — customer support PII
	regexp.MustCompile(`(?i)INTERCOM`),   // Intercom — customer chat PII
	regexp.MustCompile(`(?i)HUBSPOT`),    // HubSpot CRM — customer PII
	regexp.MustCompile(`(?i)SALESFORCE`), // Salesforce — enterprise CRM
	regexp.MustCompile(`(?i)SHOPIFY`),    // Shopify — store orders, customer data
	regexp.MustCompile(`(?i)SEGMENT`),    // Segment — all customer behavioral events
	regexp.MustCompile(`(?i)ALGOLIA`),    // Algolia — search index admin
	// Database-as-a-service
	regexp.MustCompile(`(?i)SUPABASE`),
	regexp.MustCompile(`(?i)(^|_)NEON_`), // (^|_) anchor avoids mid-word false positives
	regexp.MustCompile(`(?i)PLANETSCALE`),
	regexp.MustCompile(`(?i)TURSO`),   // Turso — SQLite-at-edge
	regexp.MustCompile(`(?i)UPSTASH`), // Upstash — serverless Redis/Kafka
	regexp.MustCompile(`(?i)ELASTIC`), // Elasticsearch/Elastic Cloud
}

// credentialSuffixPatterns matches generic credential terms in env var names.
// These match standalone without requiring a provider keyword.
var credentialSuffixPatterns = []*regexp.Regexp{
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
	// OpenAI - more-specific prefixes listed first so they match before the generic sk- entry.
	{prefix: "sk-proj-", totalLen: 56, severity: models.SeverityHigh, providerTag: "OpenAI project"},
	{prefix: "sk-admin-", totalLen: 57, severity: models.SeverityHigh, providerTag: "OpenAI admin"},
	// sk- is shared by many tools (OpenAI legacy, LangChain proxies, self-hosted LLMs, etc.).
	// Flag as UNCERTAIN so the user can confirm the actual provider via the variable name.
	{prefix: "sk-", totalLen: 51, severity: models.SeverityUncertain, providerTag: "possible OpenAI legacy or other sk- key"},
	// Anthropic - prefix is distinctive enough for HIGH confidence.
	{prefix: "sk-ant-", totalLen: 108, severity: models.SeverityHigh, providerTag: "Anthropic"},
	// Stripe - underscore separator makes these provider-specific.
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
	// Twilio API key SID - SK + 32 hex chars = 34 total.
	// SeverityUncertain: SK prefix is broad, false positives are likely.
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
	// Tavily — tvly- prefix + 40 chars = 45 total.
	{prefix: "tvly-", totalLen: 45, severity: models.SeverityHigh, providerTag: "Tavily search"},
	// LangSmith — lsv2_pt_ (personal access) or lsv2_sk_ (service key) prefix + 40 chars.
	{prefix: "lsv2_pt_", totalLen: 48, severity: models.SeverityHigh, providerTag: "LangSmith API key"},
	{prefix: "lsv2_sk_", totalLen: 48, severity: models.SeverityHigh, providerTag: "LangSmith service key"},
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

func (s *APIKeyScanner) Name() string { return "api_keys" }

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
func (s *APIKeyScanner) scanEnvKeys(seenEnvNames map[string]bool) []models.Finding {
	var findings []models.Finding

	// KEYS-01: Built-in high-risk env vars (sorted for deterministic output).
	keys := make([]string, 0, len(HighRiskEnvKeys))
	for k := range HighRiskEnvKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if os.Getenv(key) != "" {
			seenEnvNames[key] = true
			findings = append(findings, models.Finding{
				Scanner:     "api_keys",
				Resource:    key,
				Severity:    models.SeverityHigh,
				Description: "Can be used to make authenticated API calls.",
			})
		}
	}

	// Extra env keys from user config (sorted for deterministic output).
	if len(s.ExtraEnvKeys) > 0 {
		extraKeys := make([]string, len(s.ExtraEnvKeys))
		copy(extraKeys, s.ExtraEnvKeys)
		sort.Strings(extraKeys)
		for _, key := range extraKeys {
			if HighRiskEnvKeys[key] || seenEnvNames[key] {
				continue
			}
			if os.Getenv(key) != "" {
				seenEnvNames[key] = true
				findings = append(findings, models.Finding{
					Scanner:     "api_keys",
					Resource:    key,
					Severity:    models.SeverityHigh,
					Description: "Can be used to make authenticated API calls.",
				})
			}
		}
	}

	return findings
}

// envEntry holds a parsed, non-empty environment variable that has not yet been claimed.
type envEntry struct {
	name  string
	value string
}

// unclaimedEnvEntries returns non-empty env vars that are not in HighRiskEnvKeys and not
// already present in seenEnvNames. It is used by scanNameRegex and scanValuePatterns to
// avoid repeating the same iteration and filtering logic in both methods.
func unclaimedEnvEntries(seenEnvNames map[string]bool) []envEntry {
	var entries []envEntry
	for _, raw := range os.Environ() {
		idx := strings.IndexByte(raw, '=')
		if idx < 0 {
			continue
		}
		name := raw[:idx]
		value := raw[idx+1:]
		if HighRiskEnvKeys[name] || value == "" || seenEnvNames[name] {
			continue
		}
		entries = append(entries, envEntry{name: name, value: value})
	}
	return entries
}

// scanNameRegex checks env var names against known provider keywords and generic
// credential terms. It catches non-standard names like MY_OPENAI_KEY that are
// missed by the exact-match HighRiskEnvKeys pass. Key names only are reported;
// values are checked only for emptiness and then discarded.
// seenEnvNames is the shared cross-pass dedup set; matched names are added to it.
func (s *APIKeyScanner) scanNameRegex(seenEnvNames map[string]bool) []models.Finding {
	var findings []models.Finding

	for _, e := range unclaimedEnvEntries(seenEnvNames) {
		matched := false
		// Provider patterns require the name to also contain a credential suffix.
		for _, re := range providerNamePatterns {
			if re.MatchString(e.name) && credentialSuffixRe.MatchString(e.name) {
				matched = true
				break
			}
		}
		// Credential suffix patterns match standalone.
		if !matched {
			for _, re := range credentialSuffixPatterns {
				if re.MatchString(e.name) {
					matched = true
					break
				}
			}
		}
		if matched {
			seenEnvNames[e.name] = true
			findings = append(findings, models.Finding{
				Scanner:     "api_keys",
				Resource:    e.name,
				Severity:    models.SeverityHigh,
				Description: "Can be used to make authenticated API calls.",
			})
		}
	}

	return findings
}

// scanValuePatterns reads env var values to match against known provider prefixes.
// Values are used only for prefix+length matching and then discarded.
func (s *APIKeyScanner) scanValuePatterns(seenEnvNames map[string]bool) []models.Finding {
	var findings []models.Finding

	for _, e := range unclaimedEnvEntries(seenEnvNames) {
		for _, p := range valuePatterns {
			if strings.HasPrefix(e.value, p.prefix) && len(e.value) == p.totalLen {
				seenEnvNames[e.name] = true
				findings = append(findings, models.Finding{
					Scanner:     "api_keys",
					Resource:    e.name, // env var NAME, never the value
					Severity:    p.severity,
					Description: fmt.Sprintf("Value matches %s API key format.", p.providerTag),
				})
				break // one finding per variable name
			}
		}
	}

	return findings
}

// scanCredentialFiles checks built-in and extra credential file paths for existence.
// File paths only are reported; file contents are never read or stored.
func (s *APIKeyScanner) scanCredentialFiles() []models.Finding {
	var findings []models.Finding

	// If home directory cannot be resolved, skip all ~-based paths to avoid
	// scanning incorrect root-relative paths (e.g. /.aws/credentials).
	homeDir := s.HomeDir
	if homeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			homeDir = h
		}
	}
	// seenPath deduplicates built-in and extra paths.
	allCredFiles := append(credentialFiles, s.ExtraCredentialFiles...)
	seenPath := make(map[string]bool, len(allCredFiles))
	for _, cf := range allCredFiles {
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

	return findings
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
