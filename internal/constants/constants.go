// Package constants defines shared constants used across all AgentGuard scanners.
package constants

// Sentinel return codes for RunCommand, mirroring the Python RC_NOT_FOUND / RC_TIMEOUT values.
const (
	RCNotFound = -1 // binary not found in PATH
	RCTimeout  = -2 // command exceeded timeout
)

// K8SProdPatterns is the set of substrings that identify a Kubernetes context as production.
var K8SProdPatterns = map[string]bool{
	"prod":       true,
	"production": true,
	"prd":        true,
	"live":       true,
}

// HighRiskEnvKeys is the exact set of environment variable names that indicate
// high-value credentials are present in the shell. Values are NEVER read or logged —
// only the key name is used. This matches the Python HIGH_RISK_ENV_KEYS frozenset exactly.
var HighRiskEnvKeys = map[string]bool{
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
