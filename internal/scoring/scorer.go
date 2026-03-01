// Package scoring provides risk scoring for agentscan results.
// Compute aggregates findings from scan results into Financial, Mutation,
// and Secret Exposure risk scores.
package scoring

import (
	"strings"

	"github.com/Pringled/agentscan/internal/models"
	"github.com/Pringled/agentscan/internal/scan"
)

// ---------------------------------------------------------------------------
// Weights and thresholds (formerly weights.go)
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Scoring engine (formerly scorer.go)
// ---------------------------------------------------------------------------

// Compute aggregates all findings from scan results and returns a populated RiskReport.
func Compute(scanResults []models.ScanResult) models.RiskReport {
	var findings []models.Finding
	for _, result := range scanResults {
		findings = append(findings, result.Findings...)
	}

	fin := financial(findings)
	mut := mutation(findings)
	sec := secretExposure(findings)

	return models.RiskReport{
		ScanResults:    scanResults,
		Financial:      &fin,
		Mutation:       &mut,
		SecretExposure: &sec,
	}
}

// uncertainWeight is the flat weight added per UNCERTAIN finding to each risk dimension.
// UNCERTAIN means the check could not complete (e.g. timeout) — unknown ≠ safe.
const uncertainWeight = 1.0

// financial computes the Financial risk score from findings.
// Adds weight per finding whose resource matches a key in financialWeights, capped at 10.0.
// UNCERTAIN findings each contribute a small flat weight (uncertainWeight).
func financial(findings []models.Finding) models.RiskScore {
	raw := 0.0
	for _, f := range findings {
		if f.Severity == models.SeverityUncertain {
			raw += uncertainWeight
			continue
		}
		if weight, ok := FinancialWeight(f.Resource); ok {
			raw += weight
		}
	}
	score := min(raw, 10.0)
	return models.RiskScore{Score: score, Label: ScoreToLabel(score)}
}

// mutation computes the Mutation risk score from findings.
//
// Scoring rules (in priority order):
//   - UNCERTAIN findings → flat uncertainWeight (+1)
//   - kubectl:wildcard: prefix → +3
//   - kubectl: prefix (non-wildcard) → +3 if prod context, else +1
//   - Exact match in mutationWeights → add weight
//
// Score capped at 10.0.
func mutation(findings []models.Finding) models.RiskScore {
	raw := 0.0
	for _, f := range findings {
		if f.Severity == models.SeverityUncertain {
			raw += uncertainWeight
			continue
		}
		resource := f.Resource
		switch {
		case strings.HasPrefix(resource, K8SWildcardPrefix):
			raw += 3
		case strings.HasPrefix(resource, "kubectl:"):
			// Non-wildcard kubectl context — check if prod pattern
			resourceLower := strings.ToLower(resource)
			isProd := false
			for _, pattern := range scan.K8SProdPatterns {
				if strings.Contains(resourceLower, pattern) {
					isProd = true
					break
				}
			}
			if isProd {
				raw += 3
			} else {
				raw += 1
			}
		default:
			if weight, ok := MutationWeight(resource); ok {
				raw += weight
			}
		}
	}
	score := min(raw, 10.0)
	return models.RiskScore{Score: score, Label: ScoreToLabel(score)}
}

// secretExposure computes the Secret Exposure risk score from findings.
//
// Scoring rules:
//   - UNCERTAIN findings each contribute a flat uncertainWeight (+1).
//   - Each distinct resource in HighRiskEnvKeys adds SecretEnvWeight (+2).
//   - .env file resource adds +2.
//   - Score capped at SecretScoreCap (10).
//
// A seen set prevents double-counting the same resource across multiple scanners.
func secretExposure(findings []models.Finding) models.RiskScore {
	raw := 0.0
	seen := make(map[string]struct{})

	for _, f := range findings {
		if f.Severity == models.SeverityUncertain {
			raw += uncertainWeight
			continue
		}

		resource := f.Resource
		if _, already := seen[resource]; already {
			continue
		}

		// .env file finding
		if resource == SecretEnvFileResource {
			seen[resource] = struct{}{}
			raw += 2
			continue
		}

		// Use the authoritative accessor from scan so detection and scoring always agree.
		if scan.IsHighRiskEnvKey(resource) {
			seen[resource] = struct{}{}
			raw += SecretEnvWeight
		}
	}

	score := min(raw, SecretScoreCap)
	return models.RiskScore{Score: score, Label: ScoreToLabel(score)}
}
