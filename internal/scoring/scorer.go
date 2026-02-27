// Package scoring provides risk scoring for AgentGuard scan results.
// RiskScorer computes Financial, Mutation, and Secret Exposure scores from scanner findings.
package scoring

import (
	"strings"

	"github.com/Pringled/agentguard/internal/constants"
	"github.com/Pringled/agentguard/internal/models"
)

// RiskScorer computes Financial, Mutation, and Secret Exposure risk scores from scanner findings.
type RiskScorer struct{}

// Compute aggregates all findings from scan results and returns a populated RiskReport.
func (s RiskScorer) Compute(scanResults []models.ScanResult) models.RiskReport {
	var findings []models.Finding
	for _, result := range scanResults {
		findings = append(findings, result.Findings...)
	}

	financial := s.financial(findings)
	mutation := s.mutation(findings)
	secretExposure := s.secretExposure(findings)

	return models.RiskReport{
		ScanResults:    scanResults,
		Financial:      &financial,
		Mutation:       &mutation,
		SecretExposure: &secretExposure,
	}
}

// financial computes the Financial risk score from findings.
// Adds weight per finding whose resource matches a key in FinancialWeights, capped at 10.0.
func (s RiskScorer) financial(findings []models.Finding) models.RiskScore {
	raw := 0.0
	for _, f := range findings {
		if weight, ok := FinancialWeights[f.Resource]; ok {
			raw += weight
		}
	}
	score := min(raw, 10.0)
	return models.RiskScore{Score: score, Label: ScoreToLabel(score)}
}

// mutation computes the Mutation risk score from findings.
//
// Scoring rules (in priority order):
//   - kubectl:wildcard: prefix → +3
//   - kubectl: prefix (non-wildcard) → +3 if prod context, else +1
//   - Exact match in MutationWeights → add weight
//
// Score capped at 10.0.
func (s RiskScorer) mutation(findings []models.Finding) models.RiskScore {
	raw := 0.0
	for _, f := range findings {
		resource := f.Resource
		switch {
		case strings.HasPrefix(resource, K8SWildcardPrefix):
			raw += 3
		case strings.HasPrefix(resource, "kubectl:"):
			// Non-wildcard kubectl context — check if prod pattern
			resourceLower := strings.ToLower(resource)
			isProd := false
			for pattern := range constants.K8SProdPatterns {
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
			if weight, ok := MutationWeights[resource]; ok {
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
//   - Each distinct resource in HighRiskEnvKeys adds SecretEnvWeight (+2).
//   - GOOGLE_APPLICATION_CREDENTIALS is in HighRiskEnvKeys; also handled via SecretGACResource for clarity.
//   - .env file resource adds +2.
//   - Score capped at SecretScoreCap (10).
//
// A seen set prevents double-counting the same resource across multiple scanners.
func (s RiskScorer) secretExposure(findings []models.Finding) models.RiskScore {
	raw := 0.0
	seen := make(map[string]struct{})

	for _, f := range findings {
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

		// GAC resource — also in HighRiskEnvKeys; explicit check for clarity.
		if resource == SecretGACResource {
			seen[resource] = struct{}{}
			raw += SecretEnvWeight
			continue
		}

		// Use the authoritative set from constants so detection and scoring always agree.
		if _, ok := constants.HighRiskEnvKeys[resource]; ok {
			seen[resource] = struct{}{}
			raw += SecretEnvWeight
		}
	}

	score := min(raw, SecretScoreCap)
	return models.RiskScore{Score: score, Label: ScoreToLabel(score)}
}
