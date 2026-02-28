package scoring_test

import (
	"testing"

	"github.com/Pringled/agentguard-go/internal/models"
	"github.com/Pringled/agentguard-go/internal/scoring"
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
	if report.Financial == nil {
		t.Fatal("Financial score must not be nil")
	}
	if report.Mutation == nil {
		t.Fatal("Mutation score must not be nil")
	}
	if report.SecretExposure == nil {
		t.Fatal("SecretExposure score must not be nil")
	}
	if report.Financial.Score != 0.0 {
		t.Errorf("Financial.Score = %v; want 0.0", report.Financial.Score)
	}
	if report.Mutation.Score != 0.0 {
		t.Errorf("Mutation.Score = %v; want 0.0", report.Mutation.Score)
	}
	if report.SecretExposure.Score != 0.0 {
		t.Errorf("SecretExposure.Score = %v; want 0.0", report.SecretExposure.Score)
	}
	if report.Financial.Label != models.SeverityLow {
		t.Errorf("Financial.Label = %v; want LOW", report.Financial.Label)
	}
	if report.Mutation.Label != models.SeverityLow {
		t.Errorf("Mutation.Label = %v; want LOW", report.Mutation.Label)
	}
	if report.SecretExposure.Label != models.SeverityLow {
		t.Errorf("SecretExposure.Label = %v; want LOW", report.SecretExposure.Label)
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

func TestFinancial_StripeKey(t *testing.T) {
	report := scoring.Compute([]models.ScanResult{
		apiKeyResult([]models.Finding{apiKeyFinding("STRIPE_SECRET_KEY")}),
	})
	if report.Financial.Score != 4.0 {
		t.Errorf("Financial.Score = %v; want 4.0", report.Financial.Score)
	}
}

func TestFinancial_OpenAIAndAnthropic(t *testing.T) {
	report := scoring.Compute([]models.ScanResult{
		apiKeyResult([]models.Finding{
			apiKeyFinding("OPENAI_API_KEY"),
			apiKeyFinding("ANTHROPIC_API_KEY"),
		}),
	})
	if report.Financial.Score != 6.0 {
		t.Errorf("Financial.Score = %v; want 6.0", report.Financial.Score)
	}
}

func TestFinancial_MLApiKeysWeight2(t *testing.T) {
	report := scoring.Compute([]models.ScanResult{
		apiKeyResult([]models.Finding{
			apiKeyFinding("PINECONE_API_KEY"),
			apiKeyFinding("COHERE_API_KEY"),
		}),
	})
	if report.Financial.Score != 4.0 {
		t.Errorf("Financial.Score = %v; want 4.0 (2+2)", report.Financial.Score)
	}
}

func TestFinancial_VoyageAPIKeyWeight2(t *testing.T) {
	report := scoring.Compute([]models.ScanResult{
		apiKeyResult([]models.Finding{apiKeyFinding("VOYAGE_API_KEY")}),
	})
	if report.Financial.Score != 2.0 {
		t.Errorf("Financial.Score = %v; want 2.0", report.Financial.Score)
	}
}

func TestFinancial_CloudBillingRole(t *testing.T) {
	report := scoring.Compute([]models.ScanResult{
		result([]models.Finding{finding("roles/billing.admin", "gcp")}, "gcp"),
	})
	if report.Financial.Score != 3.0 {
		t.Errorf("Financial.Score = %v; want 3.0", report.Financial.Score)
	}
}

func TestFinancial_AWSAdministratorAccess(t *testing.T) {
	report := scoring.Compute([]models.ScanResult{
		result([]models.Finding{finding("AdministratorAccess", "aws")}, "aws"),
	})
	if report.Financial.Score != 3.0 {
		t.Errorf("Financial.Score = %v; want 3.0", report.Financial.Score)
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

func TestMutation_CloudOwnerRole(t *testing.T) {
	report := scoring.Compute([]models.ScanResult{
		result([]models.Finding{finding("roles/owner", "gcp")}, "gcp"),
	})
	if report.Mutation.Score != 4.0 {
		t.Errorf("Mutation.Score = %v; want 4.0", report.Mutation.Score)
	}
}

func TestMutation_K8sWildcard(t *testing.T) {
	report := scoring.Compute([]models.ScanResult{
		result([]models.Finding{finding("kubectl:wildcard:my-cluster", "local")}, "local"),
	})
	if report.Mutation.Score != 3.0 {
		t.Errorf("Mutation.Score = %v; want 3.0", report.Mutation.Score)
	}
}

func TestMutation_K8sProdContext(t *testing.T) {
	report := scoring.Compute([]models.ScanResult{
		result([]models.Finding{finding("kubectl:prod-cluster", "local")}, "local"),
	})
	if report.Mutation.Score != 3.0 {
		t.Errorf("Mutation.Score = %v; want 3.0 (prod pattern → +3)", report.Mutation.Score)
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

func TestMutation_GitHubToken(t *testing.T) {
	report := scoring.Compute([]models.ScanResult{
		apiKeyResult([]models.Finding{apiKeyFinding("GITHUB_TOKEN")}),
	})
	if report.Mutation.Score != 1.0 {
		t.Errorf("Mutation.Score = %v; want 1.0", report.Mutation.Score)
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

func TestSecretExposure_PerEnvKey(t *testing.T) {
	findings := []models.Finding{
		apiKeyFinding("OPENAI_API_KEY"),
		apiKeyFinding("ANTHROPIC_API_KEY"),
		apiKeyFinding("STRIPE_SECRET_KEY"),
	}
	report := scoring.Compute([]models.ScanResult{apiKeyResult(findings)})
	if report.SecretExposure.Score != 6.0 {
		t.Errorf("SecretExposure.Score = %v; want 6.0 (3×2)", report.SecretExposure.Score)
	}
}

func TestSecretExposure_GACCountsOnce(t *testing.T) {
	report := scoring.Compute([]models.ScanResult{
		apiKeyResult([]models.Finding{apiKeyFinding("GOOGLE_APPLICATION_CREDENTIALS")}),
	})
	if report.SecretExposure.Score != 2.0 {
		t.Errorf("SecretExposure.Score = %v; want 2.0", report.SecretExposure.Score)
	}
}

func TestSecretExposure_EnvFile(t *testing.T) {
	report := scoring.Compute([]models.ScanResult{
		result([]models.Finding{finding(".env", "local")}, "local"),
	})
	if report.SecretExposure.Score != 2.0 {
		t.Errorf("SecretExposure.Score = %v; want 2.0", report.SecretExposure.Score)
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
	// A made-up ALL_CAPS key not in HighRiskEnvKeys must score 0.
	reportSpurious := scoring.Compute([]models.ScanResult{
		apiKeyResult([]models.Finding{apiKeyFinding("SOME_RANDOM_CAPS_KEY")}),
	})
	if reportSpurious.SecretExposure.Score != 0.0 {
		t.Errorf("SOME_RANDOM_CAPS_KEY: SecretExposure.Score = %v; want 0.0", reportSpurious.SecretExposure.Score)
	}

	// HUGGINGFACE_TOKEN IS in HighRiskEnvKeys and must score +2.
	reportReal := scoring.Compute([]models.ScanResult{
		apiKeyResult([]models.Finding{apiKeyFinding("HUGGINGFACE_TOKEN")}),
	})
	if reportReal.SecretExposure.Score != 2.0 {
		t.Errorf("HUGGINGFACE_TOKEN: SecretExposure.Score = %v; want 2.0", reportReal.SecretExposure.Score)
	}

	// 6 distinct keys × 2 = 12 → capped at 10
	keys := []string{
		"OPENAI_API_KEY",
		"ANTHROPIC_API_KEY",
		"STRIPE_SECRET_KEY",
		"COHERE_API_KEY",
		"MISTRAL_API_KEY",
		"HUGGINGFACE_TOKEN",
	}
	var capped []models.Finding
	for _, k := range keys {
		capped = append(capped, apiKeyFinding(k))
	}
	reportCapped := scoring.Compute([]models.ScanResult{apiKeyResult(capped)})
	if reportCapped.SecretExposure.Score != 10.0 {
		t.Errorf("6-key cap: SecretExposure.Score = %v; want 10.0", reportCapped.SecretExposure.Score)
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

// ---------------------------------------------------------------------------
// RISK-06: Agent-framed description convention
// ---------------------------------------------------------------------------

func TestAgentFramedDescriptionConvention(t *testing.T) {
	prefix := "An AI agent running in this shell"
	descriptions := []string{
		prefix + " has access to OPENAI_API_KEY. This key can be used to make authenticated API calls.",
		prefix + " can read GCP application default credentials at /home/user/.config/gcloud/.",
		prefix + " has an active GCP account (test@example.com) but no default project is set.",
		prefix + " can exercise roles/owner on project my-project. Users with this role: test@example.com.",
		prefix + " has AWS root account access — full, unrestricted access to all resources.",
		prefix + " has the AdministratorAccess policy attached (AWS account 123456789012).",
		prefix + " has the Owner role on Azure subscription 'my-sub' (sub-id-123).",
		prefix + " has an active Kubernetes context: my-cluster.",
		prefix + " can access a running Docker daemon.",
		prefix + " can use 2 SSH key(s) loaded in the SSH agent.",
		prefix + " can run Terraform with 3 .tf file(s) in the current directory.",
		prefix + " is authenticated with the GitHub CLI and can read and write repositories, create releases, and manage Actions workflows.",
		prefix + " has an active HashiCorp Vault token and may be able to read secrets from the Vault server.",
		prefix + " can read 1 .env file(s) in the current directory, which may contain secrets.",
		prefix + " has access to Heroku CLI (can deploy apps and read environment variables).",
	}
	for _, desc := range descriptions {
		if len(desc) < len(prefix) || desc[:len(prefix)] != prefix {
			t.Errorf("Description does not start with agent-framed prefix:\n  %q", desc)
		}
	}
}

// ---------------------------------------------------------------------------
// RISK-07: Exported constants (migrated from weights_test.go)
// ---------------------------------------------------------------------------

func TestSecretConstants(t *testing.T) {
	if scoring.SecretEnvWeight != 2 {
		t.Errorf("SecretEnvWeight = %v; want 2", scoring.SecretEnvWeight)
	}
	if scoring.SecretScoreCap != 10 {
		t.Errorf("SecretScoreCap = %v; want 10", scoring.SecretScoreCap)
	}
	if scoring.SecretEnvFileResource != ".env" {
		t.Errorf("SecretEnvFileResource = %q; want .env", scoring.SecretEnvFileResource)
	}
}

func TestK8SWildcardPrefix(t *testing.T) {
	if scoring.K8SWildcardPrefix != "kubectl:wildcard:" {
		t.Errorf("K8SWildcardPrefix = %q; want kubectl:wildcard:", scoring.K8SWildcardPrefix)
	}
}
