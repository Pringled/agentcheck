// Package constants defines shared constants used across all AgentGuard scanners.
package constants

// Sentinel return codes for RunCommand, mirroring the Python RC_NOT_FOUND / RC_TIMEOUT values.
const (
	RCNotFound = -1 // binary not found in PATH
	RCTimeout  = -2 // command exceeded timeout
)

// k8sProdPatterns is the set of substrings that identify a Kubernetes context as production.
var k8sProdPatterns = map[string]bool{
	"prod":       true,
	"production": true,
	"prd":        true,
	"live":       true,
}

// K8SProdPatterns is a pre-built, read-only slice of production-context substrings.
// Callers must not modify the slice.
var K8SProdPatterns = func() []string {
	out := make([]string, 0, len(k8sProdPatterns))
	for p := range k8sProdPatterns {
		out = append(out, p)
	}
	return out
}()

// IsK8SProdPattern reports whether sub is a known production-context substring.
func IsK8SProdPattern(sub string) bool { return k8sProdPatterns[sub] }

// highRiskEnvKeys is the exact set of environment variable names that indicate
// high-value credentials are present in the shell. Values are NEVER read or logged —
// only the key name is used. This matches the Python HIGH_RISK_ENV_KEYS frozenset exactly.
var highRiskEnvKeys = map[string]bool{
	// AI / ML inference
	"OPENAI_API_KEY":      true,
	"ANTHROPIC_API_KEY":   true,
	"COHERE_API_KEY":      true,
	"MISTRAL_API_KEY":     true,
	"REPLICATE_API_KEY":   true,
	"HUGGINGFACE_TOKEN":   true,
	"TOGETHER_API_KEY":    true,
	"GROQ_API_KEY":        true,
	"VOYAGE_API_KEY":      true,
	"ELEVEN_LABS_API_KEY": true,
	"PINECONE_API_KEY":    true,

	// Cloud — env-based credentials
	"AWS_ACCESS_KEY_ID":              true,
	"AWS_SECRET_ACCESS_KEY":          true,
	"AWS_SESSION_TOKEN":              true,
	"GOOGLE_APPLICATION_CREDENTIALS": true,
	"AZURE_CLIENT_SECRET":            true,
	"AZURE_CLIENT_ID":                true,
	"AZURE_TENANT_ID":                true,

	// Source control & CI/CD
	"GITHUB_TOKEN":           true,
	"GITLAB_TOKEN":           true,
	"BITBUCKET_APP_PASSWORD": true,
	"NPM_TOKEN":              true,
	"PYPI_API_TOKEN":         true,

	// Payment
	"STRIPE_SECRET_KEY":     true,
	"BRAINTREE_PRIVATE_KEY": true,
	"PAYPAL_CLIENT_SECRET":  true,
	"SQUARE_ACCESS_TOKEN":   true,

	// Messaging & comms (can exfiltrate data at scale)
	"TWILIO_AUTH_TOKEN": true,
	"SENDGRID_API_KEY":  true,
	"MAILGUN_API_KEY":   true,
	"SLACK_BOT_TOKEN":   true,
	"DISCORD_BOT_TOKEN": true,

	// Identity & auth
	"OKTA_API_TOKEN":      true,
	"AUTH0_CLIENT_SECRET": true,

	// Observability & infra
	"DATADOG_API_KEY":      true,
	"SENTRY_AUTH_TOKEN":    true,
	"VERCEL_TOKEN":         true,
	"NETLIFY_AUTH_TOKEN":   true,
	"CLOUDFLARE_API_TOKEN": true,
	"HEROKU_API_KEY":       true,
	"RAILWAY_TOKEN":        true,
	"FLY_API_TOKEN":        true,

	// Databases (connection strings often embed credentials)
	"DATABASE_URL": true,
	"MONGODB_URI":  true,
	"REDIS_URL":    true,
}

// HighRiskEnvKeys is a pre-built, read-only slice of all high-risk env-var names.
// Callers must not modify the slice.
var HighRiskEnvKeys = func() []string {
	out := make([]string, 0, len(highRiskEnvKeys))
	for k := range highRiskEnvKeys {
		out = append(out, k)
	}
	return out
}()

// IsHighRiskEnvKey reports whether key is a known high-risk credential environment variable name.
func IsHighRiskEnvKey(key string) bool { return highRiskEnvKeys[key] }

// HighRiskEnvKeyCount returns the total number of high-risk env-var names.
func HighRiskEnvKeyCount() int { return len(highRiskEnvKeys) }
