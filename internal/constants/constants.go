// Package constants defines shared constants used across all AgentGuard scanners.
package constants

// Sentinel return codes for RunCommand, mirroring the Python RC_NOT_FOUND / RC_TIMEOUT values.
const (
	RCNotFound = -1 // binary not found in PATH
	RCTimeout  = -2 // command exceeded timeout
)

// K8SProdPatterns is the set of substrings that identify a Kubernetes context as production.
var K8SProdPatterns = map[string]struct{}{
	"prod":       {},
	"production": {},
	"prd":        {},
	"live":       {},
}

// HighRiskEnvKeys is the exact set of environment variable names that indicate
// high-value credentials are present in the shell. Values are NEVER read or logged —
// only the key name is used. This matches the Python HIGH_RISK_ENV_KEYS frozenset exactly.
var HighRiskEnvKeys = map[string]struct{}{
	// AI / ML inference
	"OPENAI_API_KEY":      {},
	"ANTHROPIC_API_KEY":   {},
	"COHERE_API_KEY":      {},
	"MISTRAL_API_KEY":     {},
	"REPLICATE_API_KEY":   {},
	"HUGGINGFACE_TOKEN":   {},
	"TOGETHER_API_KEY":    {},
	"GROQ_API_KEY":        {},
	"VOYAGE_API_KEY":      {},
	"ELEVEN_LABS_API_KEY": {},
	"PINECONE_API_KEY":    {},

	// Cloud — env-based credentials
	"AWS_ACCESS_KEY_ID":              {},
	"AWS_SECRET_ACCESS_KEY":          {},
	"AWS_SESSION_TOKEN":              {},
	"GOOGLE_APPLICATION_CREDENTIALS": {},
	"AZURE_CLIENT_SECRET":            {},
	"AZURE_CLIENT_ID":                {},
	"AZURE_TENANT_ID":                {},

	// Source control & CI/CD
	"GITHUB_TOKEN":           {},
	"GITLAB_TOKEN":           {},
	"BITBUCKET_APP_PASSWORD": {},
	"NPM_TOKEN":              {},
	"PYPI_API_TOKEN":         {},

	// Payment
	"STRIPE_SECRET_KEY":    {},
	"BRAINTREE_PRIVATE_KEY": {},
	"PAYPAL_CLIENT_SECRET": {},
	"SQUARE_ACCESS_TOKEN":  {},

	// Messaging & comms (can exfiltrate data at scale)
	"TWILIO_AUTH_TOKEN": {},
	"SENDGRID_API_KEY":  {},
	"MAILGUN_API_KEY":   {},
	"SLACK_BOT_TOKEN":   {},
	"DISCORD_BOT_TOKEN": {},

	// Identity & auth
	"OKTA_API_TOKEN":      {},
	"AUTH0_CLIENT_SECRET": {},

	// Observability & infra
	"DATADOG_API_KEY":      {},
	"SENTRY_AUTH_TOKEN":    {},
	"VERCEL_TOKEN":         {},
	"NETLIFY_AUTH_TOKEN":   {},
	"CLOUDFLARE_API_TOKEN": {},
	"HEROKU_API_KEY":       {},
	"RAILWAY_TOKEN":        {},
	"FLY_API_TOKEN":        {},

	// Databases (connection strings often embed credentials)
	"DATABASE_URL": {},
	"MONGODB_URI":  {},
	"REDIS_URL":    {},
}
