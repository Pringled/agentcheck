package scoring_test

import (
	"testing"

	"github.com/Pringled/agentguard-go/internal/models"
	"github.com/Pringled/agentguard-go/internal/scoring"
)

// ---------------------------------------------------------------------------
// ScoreToLabel boundary tests
// ---------------------------------------------------------------------------

func TestScoreToLabel_Boundaries(t *testing.T) {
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
// FinancialWeights
// ---------------------------------------------------------------------------

func TestFinancialWeights_Stripe(t *testing.T) {
	if w, _ := scoring.FinancialWeight("STRIPE_SECRET_KEY"); w != 4 {
		t.Error("STRIPE_SECRET_KEY weight must be 4")
	}
}

func TestFinancialWeights_OpenAI_Anthropic(t *testing.T) {
	if w, _ := scoring.FinancialWeight("OPENAI_API_KEY"); w != 3 {
		t.Error("OPENAI_API_KEY weight must be 3")
	}
	if w, _ := scoring.FinancialWeight("ANTHROPIC_API_KEY"); w != 3 {
		t.Error("ANTHROPIC_API_KEY weight must be 3")
	}
}

func TestFinancialWeights_MLApiKeys_Weight2(t *testing.T) {
	mlKeys := []string{
		"COHERE_API_KEY",
		"MISTRAL_API_KEY",
		"REPLICATE_API_KEY",
		"HUGGINGFACE_TOKEN",
		"TOGETHER_API_KEY",
		"GROQ_API_KEY",
		"PINECONE_API_KEY",
	}
	for _, key := range mlKeys {
		if w, _ := scoring.FinancialWeight(key); w != 2 {
			t.Errorf("FinancialWeight(%q) = %v; want 2", key, w)
		}
	}
}

func TestFinancialWeights_VoyageAPIKey_Weight2(t *testing.T) {
	if w, _ := scoring.FinancialWeight("VOYAGE_API_KEY"); w != 2 {
		t.Error("VOYAGE_API_KEY weight must be 2")
	}
}

func TestFinancialWeights_CloudBilling(t *testing.T) {
	if w, _ := scoring.FinancialWeight("roles/billing.admin"); w != 3 {
		t.Error("roles/billing.admin weight must be 3")
	}
	if w, _ := scoring.FinancialWeight("roles/owner"); w != 3 {
		t.Error("roles/owner weight must be 3")
	}
}

// ---------------------------------------------------------------------------
// MutationWeights
// ---------------------------------------------------------------------------

func TestMutationWeights_CloudAdmin(t *testing.T) {
	cases := map[string]float64{
		"roles/owner":         4,
		"AdministratorAccess": 4,
		"Owner":               4,
		"root":                4,
	}
	for key, want := range cases {
		if w, _ := scoring.MutationWeight(key); w != want {
			t.Errorf("MutationWeight(%q) = %v; want %v", key, w, want)
		}
	}
}

func TestMutationWeights_InfraTools(t *testing.T) {
	cases := map[string]float64{
		"docker":    2,
		"ssh-agent": 2,
		"terraform": 2,
		"gh":        2,
		"vault":     3,
	}
	for key, want := range cases {
		if w, _ := scoring.MutationWeight(key); w != want {
			t.Errorf("MutationWeight(%q) = %v; want %v", key, w, want)
		}
	}
}

// ---------------------------------------------------------------------------
// Secret Exposure constants
// ---------------------------------------------------------------------------

func TestSecretConstants(t *testing.T) {
	if scoring.SecretEnvWeight != 2 {
		t.Errorf("SecretEnvWeight = %v; want 2", scoring.SecretEnvWeight)
	}
	if scoring.SecretScoreCap != 10 {
		t.Errorf("SecretScoreCap = %v; want 10", scoring.SecretScoreCap)
	}
	if scoring.SecretGACResource != "GOOGLE_APPLICATION_CREDENTIALS" {
		t.Errorf("SecretGACResource = %q; want GOOGLE_APPLICATION_CREDENTIALS", scoring.SecretGACResource)
	}
	if scoring.SecretEnvFileResource != ".env" {
		t.Errorf("SecretEnvFileResource = %q; want .env", scoring.SecretEnvFileResource)
	}
}

// ---------------------------------------------------------------------------
// K8SWildcardPrefix
// ---------------------------------------------------------------------------

func TestK8SWildcardPrefix(t *testing.T) {
	if scoring.K8SWildcardPrefix != "kubectl:wildcard:" {
		t.Errorf("K8SWildcardPrefix = %q; want kubectl:wildcard:", scoring.K8SWildcardPrefix)
	}
}
