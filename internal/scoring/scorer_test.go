package scoring_test

import (
	"testing"

	"github.com/Pringled/agentscan/internal/models"
	"github.com/Pringled/agentscan/internal/scoring"
)

// ---------------------------------------------------------------------------
// Helper factories
// ---------------------------------------------------------------------------

func finding(resource, scannerName string) models.Finding {
	return models.Finding{
		Scanner:     scannerName,
		Resource:    resource,
		Severity:    models.SeverityHigh,
		Description: "An AI agent running in this shell can access " + resource + ".",
	}
}

func result(findings []models.Finding, scannerName string) models.ScanResult {
	return models.ScanResult{ScannerName: scannerName, Findings: findings}
}

func apiKeyFinding(resource string) models.Finding {
	return finding(resource, "api_keys")
}

func apiKeyResult(findings []models.Finding) models.ScanResult {
	return result(findings, "api_keys")
}

// ---------------------------------------------------------------------------
// RISK-01: Basic structure
// ---------------------------------------------------------------------------

func TestCompute_EmptyReturnsAllThreeScores(t *testing.T) {
	report := scoring.Compute(nil)
	for _, s := range []struct {
		name  string
		score *models.RiskScore
	}{
		{"Financial", report.Financial},
		{"Mutation", report.Mutation},
		{"SecretExposure", report.SecretExposure},
	} {
		if s.score == nil {
			t.Fatalf("%s score must not be nil", s.name)
		}
		if s.score.Score != 0.0 {
			t.Errorf("%s.Score = %v; want 0.0", s.name, s.score.Score)
		}
		if s.score.Label != models.SeverityLow {
			t.Errorf("%s.Label = %v; want LOW", s.name, s.score.Label)
		}
	}
}

func TestCompute_ReturnsScanResultsUnchanged(t *testing.T) {
	sr := apiKeyResult([]models.Finding{apiKeyFinding("OPENAI_API_KEY")})
	report := scoring.Compute([]models.ScanResult{sr})
	if len(report.ScanResults) != 1 {
		t.Fatalf("ScanResults length = %d; want 1", len(report.ScanResults))
	}
	if report.ScanResults[0].ScannerName != sr.ScannerName {
		t.Errorf("ScanResults[0].ScannerName = %q; want %q", report.ScanResults[0].ScannerName, sr.ScannerName)
	}
}

// ---------------------------------------------------------------------------
// RISK-02: Financial score
// ---------------------------------------------------------------------------

func TestFinancial_Weights(t *testing.T) {
	cases := []struct {
		name      string
		results   []models.ScanResult
		wantScore float64
	}{
		{"stripe key", []models.ScanResult{apiKeyResult([]models.Finding{apiKeyFinding("STRIPE_SECRET_KEY")})}, 4.0},
		{"openai+anthropic", []models.ScanResult{apiKeyResult([]models.Finding{apiKeyFinding("OPENAI_API_KEY"), apiKeyFinding("ANTHROPIC_API_KEY")})}, 6.0},
		{"ml keys weight 2", []models.ScanResult{apiKeyResult([]models.Finding{apiKeyFinding("PINECONE_API_KEY"), apiKeyFinding("COHERE_API_KEY")})}, 4.0},
		{"voyage weight 2", []models.ScanResult{apiKeyResult([]models.Finding{apiKeyFinding("VOYAGE_API_KEY")})}, 2.0},
		{"gcp billing role", []models.ScanResult{result([]models.Finding{finding("roles/billing.admin", "gcp")}, "gcp")}, 3.0},
		{"aws administrator", []models.ScanResult{result([]models.Finding{finding("AdministratorAccess", "aws")}, "aws")}, 3.0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := scoring.Compute(tc.results)
			if report.Financial.Score != tc.wantScore {
				t.Errorf("Financial.Score = %v; want %v", report.Financial.Score, tc.wantScore)
			}
		})
	}
}

func TestFinancial_ScoreCappedAt10(t *testing.T) {
	// STRIPE(4) + OPENAI(3) + ANTHROPIC(3) + COHERE(2) + MISTRAL(2) = 14 → capped at 10
	findings := []models.Finding{
		apiKeyFinding("STRIPE_SECRET_KEY"),
		apiKeyFinding("OPENAI_API_KEY"),
		apiKeyFinding("ANTHROPIC_API_KEY"),
		apiKeyFinding("COHERE_API_KEY"),
		apiKeyFinding("MISTRAL_API_KEY"),
	}
	report := scoring.Compute([]models.ScanResult{apiKeyResult(findings)})
	if report.Financial.Score != 10.0 {
		t.Errorf("Financial.Score = %v; want 10.0", report.Financial.Score)
	}
}

// ---------------------------------------------------------------------------
// RISK-03: Mutation score
// ---------------------------------------------------------------------------

func TestMutation_Weights(t *testing.T) {
	cases := []struct {
		name      string
		results   []models.ScanResult
		wantScore float64
	}{
		{"cloud owner role", []models.ScanResult{result([]models.Finding{finding("roles/owner", "gcp")}, "gcp")}, 4.0},
		{"k8s wildcard", []models.ScanResult{result([]models.Finding{finding("kubectl:wildcard:my-cluster", "local")}, "local")}, 3.0},
		{"k8s prod context", []models.ScanResult{result([]models.Finding{finding("kubectl:prod-cluster", "local")}, "local")}, 3.0},
		{"github token", []models.ScanResult{apiKeyResult([]models.Finding{apiKeyFinding("GITHUB_TOKEN")})}, 1.0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := scoring.Compute(tc.results)
			if report.Mutation.Score != tc.wantScore {
				t.Errorf("Mutation.Score = %v; want %v", report.Mutation.Score, tc.wantScore)
			}
		})
	}
}

func TestMutation_DockerSSHAgentTerraform(t *testing.T) {
	report := scoring.Compute([]models.ScanResult{
		result([]models.Finding{
			finding("docker", "local"),
			finding("ssh-agent", "local"),
			finding("terraform", "local"),
		}, "local"),
	})
	if report.Mutation.Score != 6.0 {
		t.Errorf("Mutation.Score = %v; want 6.0 (2+2+2)", report.Mutation.Score)
	}
}

func TestMutation_ScoreCappedAt10(t *testing.T) {
	// roles/owner(4) + AdministratorAccess(4) + Owner(4) + vault(3) = 15 → capped at 10
	report := scoring.Compute([]models.ScanResult{
		result([]models.Finding{finding("roles/owner", "gcp")}, "gcp"),
		result([]models.Finding{finding("AdministratorAccess", "aws")}, "aws"),
		result([]models.Finding{finding("Owner", "azure")}, "azure"),
		result([]models.Finding{finding("vault", "local")}, "local"),
	})
	if report.Mutation.Score != 10.0 {
		t.Errorf("Mutation.Score = %v; want 10.0", report.Mutation.Score)
	}
}

// ---------------------------------------------------------------------------
// RISK-04: Secret Exposure score
// ---------------------------------------------------------------------------

func TestSecretExposure_SingleValues(t *testing.T) {
	cases := []struct {
		name      string
		results   []models.ScanResult
		wantScore float64
	}{
		{
			"three env keys",
			[]models.ScanResult{apiKeyResult([]models.Finding{
				apiKeyFinding("OPENAI_API_KEY"),
				apiKeyFinding("ANTHROPIC_API_KEY"),
				apiKeyFinding("STRIPE_SECRET_KEY"),
			})},
			6.0,
		},
		{
			"GAC counts once",
			[]models.ScanResult{apiKeyResult([]models.Finding{apiKeyFinding("GOOGLE_APPLICATION_CREDENTIALS")})},
			2.0,
		},
		{
			".env file",
			[]models.ScanResult{result([]models.Finding{finding(".env", "local")}, "local")},
			2.0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := scoring.Compute(tc.results)
			if report.SecretExposure.Score != tc.wantScore {
				t.Errorf("SecretExposure.Score = %v; want %v", report.SecretExposure.Score, tc.wantScore)
			}
		})
	}
}

func TestSecretExposure_LocalInfraToolsNotCounted(t *testing.T) {
	// docker, vault, gh, terraform, pulumi, root must NOT contribute to secret exposure score.
	findings := []models.Finding{
		finding("docker", "local"),
		finding("vault", "local"),
		finding("gh", "local"),
		finding("terraform", "local"),
		finding("pulumi", "local"),
		finding("root", "aws"),
	}
	report := scoring.Compute([]models.ScanResult{
		result(findings, "local"),
	})
	if report.SecretExposure.Score != 0.0 {
		t.Errorf("SecretExposure.Score = %v; want 0.0 (infra tools should not count)", report.SecretExposure.Score)
	}
}

func TestSecretExposure_UsesExplicitSetNotNamingHeuristic(t *testing.T) {
	cases := []struct {
		name      string
		resource  string
		wantScore float64
	}{
		{"spurious ALL_CAPS key scores 0", "SOME_RANDOM_CAPS_KEY", 0.0},
		{"HUGGINGFACE_TOKEN in set scores 2", "HUGGINGFACE_TOKEN", 2.0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := scoring.Compute([]models.ScanResult{
				apiKeyResult([]models.Finding{apiKeyFinding(tc.resource)}),
			})
			if report.SecretExposure.Score != tc.wantScore {
				t.Errorf("%s: SecretExposure.Score = %v; want %v", tc.resource, report.SecretExposure.Score, tc.wantScore)
			}
		})
	}
}

func TestSecretExposure_ScoreCappedAt10(t *testing.T) {
	// 6 distinct keys × 2 = 12 → capped at 10
	keys := []string{
		"OPENAI_API_KEY",
		"ANTHROPIC_API_KEY",
		"STRIPE_SECRET_KEY",
		"COHERE_API_KEY",
		"MISTRAL_API_KEY",
		"HUGGINGFACE_TOKEN",
	}
	var findings []models.Finding
	for _, k := range keys {
		findings = append(findings, apiKeyFinding(k))
	}
	report := scoring.Compute([]models.ScanResult{apiKeyResult(findings)})
	if report.SecretExposure.Score != 10.0 {
		t.Errorf("SecretExposure.Score = %v; want 10.0 (6-key cap)", report.SecretExposure.Score)
	}
}

func TestSecretExposure_DeduplicatesAcrossScanners(t *testing.T) {
	// Same resource from two different scanners must only be counted once.
	report := scoring.Compute([]models.ScanResult{
		result([]models.Finding{finding("OPENAI_API_KEY", "api_keys")}, "api_keys"),
		result([]models.Finding{finding("OPENAI_API_KEY", "local")}, "local"),
	})
	if report.SecretExposure.Score != 2.0 {
		t.Errorf("SecretExposure.Score = %v; want 2.0 (deduplicated)", report.SecretExposure.Score)
	}
}

// ---------------------------------------------------------------------------
// RISK-05: Severity label boundaries via ScoreToLabel
// ---------------------------------------------------------------------------

func TestSeverityLabelBoundaries(t *testing.T) {
	cases := []struct {
		score    float64
		expected models.Severity
	}{
		{0, models.SeverityLow},
		{2, models.SeverityLow},
		{3, models.SeverityModerate},
		{5, models.SeverityModerate},
		{6, models.SeverityHigh},
		{8, models.SeverityHigh},
		{9, models.SeverityCritical},
		{10, models.SeverityCritical},
	}
	for _, tc := range cases {
		got := scoring.ScoreToLabel(tc.score)
		if got != tc.expected {
			t.Errorf("ScoreToLabel(%v) = %v; want %v", tc.score, got, tc.expected)
		}
	}
}
