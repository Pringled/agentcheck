// Package scoring provides risk scoring weights, thresholds, and severity label mapping
// for the AgentGuard risk engine. All values mirror the Python implementation exactly.
package scoring

import (
	"github.com/Pringled/agentguard-go/internal/models"
)

// financialWeights maps finding resource names to their financial risk weight.
// Keys are matched against finding.Resource via exact string match.
var financialWeights = map[string]float64{
	// High-value AI inference keys
	"OPENAI_API_KEY":    3,
	"ANTHROPIC_API_KEY": 3,
	// Payment processors
	"STRIPE_SECRET_KEY":     4,
	"BRAINTREE_PRIVATE_KEY": 3,
	"PAYPAL_CLIENT_SECRET":  3,
	"SQUARE_ACCESS_TOKEN":   3,
	// Cloud billing-capable roles (GCP)
	"roles/billing.admin": 3,
	"roles/owner":         3,
	"roles/editor":        2,
	// AWS billing-capable
	"AdministratorAccess": 3,
	"PowerUserAccess":     2,
	// Other ML API keys
	"COHERE_API_KEY":      2,
	"MISTRAL_API_KEY":     2,
	"REPLICATE_API_KEY":   2,
	"HUGGINGFACE_TOKEN":   2,
	"TOGETHER_API_KEY":    2,
	"GROQ_API_KEY":        2,
	"VOYAGE_API_KEY":      2,
	"ELEVEN_LABS_API_KEY": 2,
	"PINECONE_API_KEY":    2,
}

// FinancialWeight returns the financial risk weight for resource, and whether it was found.
func FinancialWeight(resource string) (float64, bool) {
	w, ok := financialWeights[resource]
	return w, ok
}

// K8SWildcardPrefix is the prefix for kubectl wildcard-permission findings from LocalScanner.
const K8SWildcardPrefix = "kubectl:wildcard:"

// mutationWeights maps finding resource names to their mutation risk weight.
// Keys are matched against finding.Resource via exact string match, except for kubectl prefixes.
var mutationWeights = map[string]float64{
	// GCP admin roles
	"roles/owner":                          4,
	"roles/editor":                         3,
	"roles/compute.admin":                  3,
	"roles/iam.serviceAccountAdmin":        3,
	"roles/resourcemanager.projectCreator": 3,
	"roles/bigquery.admin":                 2,
	"roles/billing.admin":                  2,
	// AWS admin
	"AdministratorAccess": 4,
	"PowerUserAccess":     3,
	"IAMFullAccess":       3,
	// Azure admin
	"Owner":       4,
	"Contributor": 3,
	// AWS root
	"root": 4,
	// Local infrastructure tools
	"docker":       2,
	"terraform":    2,
	"ssh-agent":    2,
	"GITHUB_TOKEN": 1,
	"gh":           2,
	"vault":        3,
	"pulumi":       2,
}

// MutationWeight returns the mutation risk weight for resource, and whether it was found.
func MutationWeight(resource string) (float64, bool) {
	w, ok := mutationWeights[resource]
	return w, ok
}

// Secret Exposure constants.
const (
	// SecretEnvWeight is the score added per distinct API key type found in env vars.
	SecretEnvWeight float64 = 2

	// SecretGACResource is the resource name for Google Application Credentials env var findings.
	SecretGACResource = "GOOGLE_APPLICATION_CREDENTIALS"

	// SecretEnvFileResource is the resource name for .env file findings (from LocalScanner).
	SecretEnvFileResource = ".env"

	// SecretScoreCap is the maximum score for the Secret Exposure dimension.
	SecretScoreCap float64 = 10
)

// scoreThreshold pairs a minimum score value with the corresponding severity label.
type scoreThreshold struct {
	Min   float64
	Label models.Severity
}

// scoreThresholds maps numeric score ranges to Severity labels, ordered highest-first.
var scoreThresholds = []scoreThreshold{
	{9.0, models.SeverityCritical},
	{6.0, models.SeverityHigh},
	{3.0, models.SeverityModerate},
	{0.0, models.SeverityLow},
}

// ScoreToLabel maps a numeric score (0–10) to a Severity label.
//
// Thresholds: 0–2 → LOW, 3–5 → MODERATE, 6–8 → HIGH, 9–10 → CRITICAL.
func ScoreToLabel(score float64) models.Severity {
	for _, t := range scoreThresholds {
		if score >= t.Min {
			return t.Label
		}
	}
	return models.SeverityLow
}
