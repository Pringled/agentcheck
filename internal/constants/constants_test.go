package constants_test

import (
	"testing"

	"github.com/Pringled/agentguard-go/internal/constants"
)

func TestSentinelCodes(t *testing.T) {
	if constants.RCNotFound != -1 {
		t.Errorf("RCNotFound must be -1, got %d", constants.RCNotFound)
	}
	if constants.RCTimeout != -2 {
		t.Errorf("RCTimeout must be -2, got %d", constants.RCTimeout)
	}
}

func TestK8SProdPatterns(t *testing.T) {
	required := []string{"prod", "production", "prd", "live"}
	for _, p := range required {
		if _, ok := constants.K8SProdPatterns[p]; !ok {
			t.Errorf("K8SProdPatterns missing required pattern %q", p)
		}
	}
	if len(constants.K8SProdPatterns) != 4 {
		t.Errorf("K8SProdPatterns should have exactly 4 entries, got %d", len(constants.K8SProdPatterns))
	}
}

func TestHighRiskEnvKeysContainsExpected(t *testing.T) {
	// Spot-check a representative sample from each category
	expected := []string{
		// AI / ML
		"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "COHERE_API_KEY", "MISTRAL_API_KEY",
		"REPLICATE_API_KEY", "HUGGINGFACE_TOKEN", "TOGETHER_API_KEY", "GROQ_API_KEY",
		"VOYAGE_API_KEY", "ELEVEN_LABS_API_KEY", "PINECONE_API_KEY",
		// Cloud
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
		"GOOGLE_APPLICATION_CREDENTIALS", "AZURE_CLIENT_SECRET", "AZURE_CLIENT_ID", "AZURE_TENANT_ID",
		// SCM / CI
		"GITHUB_TOKEN", "GITLAB_TOKEN", "BITBUCKET_APP_PASSWORD", "NPM_TOKEN", "PYPI_API_TOKEN",
		// Payment
		"STRIPE_SECRET_KEY", "BRAINTREE_PRIVATE_KEY", "PAYPAL_CLIENT_SECRET", "SQUARE_ACCESS_TOKEN",
		// Messaging
		"TWILIO_AUTH_TOKEN", "SENDGRID_API_KEY", "MAILGUN_API_KEY", "SLACK_BOT_TOKEN", "DISCORD_BOT_TOKEN",
		// Identity
		"OKTA_API_TOKEN", "AUTH0_CLIENT_SECRET",
		// Observability / Infra
		"DATADOG_API_KEY", "SENTRY_AUTH_TOKEN", "VERCEL_TOKEN", "NETLIFY_AUTH_TOKEN",
		"CLOUDFLARE_API_TOKEN", "HEROKU_API_KEY", "RAILWAY_TOKEN", "FLY_API_TOKEN",
		// Databases
		"DATABASE_URL", "MONGODB_URI", "REDIS_URL",
	}
	for _, key := range expected {
		if _, ok := constants.HighRiskEnvKeys[key]; !ok {
			t.Errorf("HighRiskEnvKeys missing expected key %q", key)
		}
	}
}

func TestHighRiskEnvKeysCount(t *testing.T) {
	// Must match the Python source exactly
	if len(constants.HighRiskEnvKeys) != 45 {
		t.Errorf("HighRiskEnvKeys should have exactly 45 entries, got %d", len(constants.HighRiskEnvKeys))
	}
}

func TestHighRiskEnvKeysNoSecretValues(t *testing.T) {
	// All entries must be KEY NAMES (uppercase, underscore-separated), never values
	for key := range constants.HighRiskEnvKeys {
		if len(key) == 0 {
			t.Error("HighRiskEnvKeys contains an empty string")
		}
		// Key names should be all uppercase + underscores (basic sanity)
		for _, ch := range key {
			if !((ch >= 'A' && ch <= 'Z') || ch == '_' || (ch >= '0' && ch <= '9')) {
				t.Errorf("HighRiskEnvKeys entry %q contains unexpected character %q — looks like a value, not a key name", key, ch)
			}
		}
	}
}
