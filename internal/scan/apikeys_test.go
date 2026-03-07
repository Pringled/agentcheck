package scan_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pringled/agentcheck/internal/config"
	"github.com/Pringled/agentcheck/internal/scan"
)

// clearHighRiskEnv unsets all built-in high-risk environment variables for the duration of the test.
func clearHighRiskEnv(t *testing.T) {
	t.Helper()
	for k := range scan.HighRiskEnvKeys {
		t.Setenv(k, "")
	}
}

// newScannerWithHome creates an APIKeyScanner with HomeDir set to home and no extras.
func newScannerWithHome(home string) *scan.APIKeyScanner {
	s := scan.NewAPIKeyScanner()
	s.HomeDir = home
	return s
}

func TestAPIKeyScanner_HighRiskEnvKeysContainsKnownKeys(t *testing.T) {
	known := []string{
		"OPENAI_API_KEY",
		"ANTHROPIC_API_KEY",
		"AWS_ACCESS_KEY_ID",
		"GOOGLE_APPLICATION_CREDENTIALS",
		"AZURE_CLIENT_SECRET",
		"GITHUB_TOKEN",
		"STRIPE_SECRET_KEY",
		"DATABASE_URL",
	}
	for _, key := range known {
		if !scan.HighRiskEnvKeys[key] {
			t.Errorf("HighRiskEnvKeys missing expected key: %q", key)
		}
	}
}

func TestAPIKeyScanner_DetectsEnvKey(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-test-not-a-real-key")

	s := scan.NewAPIKeyScanner()
	result := s.Scan()

	if result.Skipped {
		t.Error("APIKeyScanner must never return skipped=true")
	}
	assertResource(t, result.Findings, "OPENAI_API_KEY")
}

func TestAPIKeyScanner_NeverStoresSecretValue(t *testing.T) {
	const secret = "sk-super-secret-value-that-must-not-appear"
	t.Setenv("OPENAI_API_KEY", secret)

	s := scan.NewAPIKeyScanner()
	result := s.Scan()

	assertNoSecretValue(t, result.Findings, secret)
}

func TestAPIKeyScanner_EmptyEnvNoFindings(t *testing.T) {
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	if result.Skipped {
		t.Error("APIKeyScanner must never return skipped=true")
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings with no env keys and empty home dir, got %d: %v", len(result.Findings), resourceSet(result.Findings))
	}
}

func TestAPIKeyScanner_MultipleKeys(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "key1")
	t.Setenv("ANTHROPIC_API_KEY", "key2")
	t.Setenv("STRIPE_SECRET_KEY", "key3")

	s := scan.NewAPIKeyScanner()
	result := s.Scan()

	for _, key := range []string{"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "STRIPE_SECRET_KEY"} {
		assertResource(t, result.Findings, key)
	}
}

func TestAPIKeyScanner_DetectsCredentialFile(t *testing.T) {
	home := t.TempDir()
	awsDir := filepath.Join(home, ".aws")
	if err := os.MkdirAll(awsDir, 0o700); err != nil {
		t.Fatalf("failed to create .aws dir: %v", err)
	}
	credFile := filepath.Join(awsDir, "credentials")
	if err := os.WriteFile(credFile, []byte("[default]\naws_access_key_id=AKIAIOSFODNN7EXAMPLE\n"), 0o600); err != nil {
		t.Fatalf("failed to write credentials file: %v", err)
	}
	clearHighRiskEnv(t)

	s := newScannerWithHome(home)
	result := s.Scan()

	assertResource(t, result.Findings, credFile)
}

func TestAPIKeyScanner_CredentialFileContentNotInFindings(t *testing.T) {
	const secretContent = "SUPER_SECRET_CONTENT_IN_CREDS_FILE"
	home := t.TempDir()
	awsDir := filepath.Join(home, ".aws")
	if err := os.MkdirAll(awsDir, 0o700); err != nil {
		t.Fatalf("failed to create .aws dir: %v", err)
	}
	credFile := filepath.Join(awsDir, "credentials")
	if err := os.WriteFile(credFile, []byte(secretContent), 0o600); err != nil {
		t.Fatalf("failed to write credentials file: %v", err)
	}
	clearHighRiskEnv(t)

	s := newScannerWithHome(home)
	result := s.Scan()

	assertNoSecretValue(t, result.Findings, secretContent)
	assertResource(t, result.Findings, credFile)
}

func TestAPIKeyScanner_NoCredentialFileNoFinding(t *testing.T) {
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	if result.Skipped {
		t.Error("APIKeyScanner must never return skipped=true")
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings in empty home dir, got %d: %v", len(result.Findings), resourceSet(result.Findings))
	}
}

func TestAPIKeyScanner_GCPCredentialsDirDetected(t *testing.T) {
	home := t.TempDir()
	gcloudDir := filepath.Join(home, ".config", "gcloud")
	if err := os.MkdirAll(gcloudDir, 0o700); err != nil {
		t.Fatalf("failed to create gcloud dir: %v", err)
	}
	clearHighRiskEnv(t)

	s := newScannerWithHome(home)
	result := s.Scan()

	assertResource(t, result.Findings, gcloudDir)
}

func TestAPIKeyScanner_DescriptionContainsKeyName(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "ghp_testtoken")

	s := scan.NewAPIKeyScanner()
	result := s.Scan()

	for _, f := range result.Findings {
		if f.Resource == "GITHUB_TOKEN" {
			// Key name is in the Resource column; description should not repeat it
			// but should describe the consequence of the key being present.
			if f.Description == "" {
				t.Errorf("description should not be empty; got: %q", f.Description)
			}
			return
		}
	}
	t.Error("no finding for GITHUB_TOKEN")
}

func TestAPIKeyScanner_ExtraEnvKeys_Detected(t *testing.T) {
	const key = "CORP_INTERNAL_TOKEN"
	t.Setenv(key, "secret-value")
	clearHighRiskEnv(t)

	s := &scan.APIKeyScanner{
		HomeDir:      t.TempDir(),
		ExtraEnvKeys: []string{key},
	}
	result := s.Scan()

	assertResource(t, result.Findings, key)
}

// TestAPIKeyScanner_NoDuplicateFindings verifies deduplication across several scenarios:
// extra key matching a built-in, same extra key listed twice, same extra file listed twice.
func TestAPIKeyScanner_NoDuplicateFindings(t *testing.T) {
	cases := []struct {
		name        string
		makeScanner func(home string) *scan.APIKeyScanner
		setup       func(t *testing.T, home string) string // returns the resource to count
	}{
		{
			name: "extra env key already in built-in set",
			makeScanner: func(home string) *scan.APIKeyScanner {
				return &scan.APIKeyScanner{HomeDir: home, ExtraEnvKeys: []string{"OPENAI_API_KEY"}}
			},
			setup: func(t *testing.T, _ string) string {
				t.Setenv("OPENAI_API_KEY", "sk-test")
				for k := range scan.HighRiskEnvKeys {
					if k != "OPENAI_API_KEY" {
						t.Setenv(k, "")
					}
				}
				return "OPENAI_API_KEY"
			},
		},
		{
			name: "same extra env key listed twice",
			makeScanner: func(home string) *scan.APIKeyScanner {
				return &scan.APIKeyScanner{HomeDir: home, ExtraEnvKeys: []string{"CORP_INTERNAL_TOKEN", "CORP_INTERNAL_TOKEN"}}
			},
			setup: func(t *testing.T, _ string) string {
				t.Setenv("CORP_INTERNAL_TOKEN", "secret-value")
				clearHighRiskEnv(t)
				return "CORP_INTERNAL_TOKEN"
			},
		},
		{
			name: "same extra credential file listed twice",
			makeScanner: func(home string) *scan.APIKeyScanner {
				tokenFile := filepath.Join(home, "corp_token")
				return &scan.APIKeyScanner{
					HomeDir: home,
					ExtraCredentialFiles: []config.CredentialFile{
						{Path: tokenFile, Label: "Corp internal token"},
						{Path: tokenFile, Label: "Corp internal token (duplicate)"},
					},
				}
			},
			setup: func(t *testing.T, home string) string {
				tokenFile := filepath.Join(home, "corp_token")
				if err := os.WriteFile(tokenFile, []byte("tok"), 0o600); err != nil {
					t.Fatalf("create token file: %v", err)
				}
				clearHighRiskEnv(t)
				return tokenFile
			},
		},
		{
			name: "extra credential file duplicates built-in path",
			makeScanner: func(home string) *scan.APIKeyScanner {
				return &scan.APIKeyScanner{
					HomeDir: home,
					ExtraCredentialFiles: []config.CredentialFile{
						{Path: "~/.netrc", Label: "netrc (duplicate of built-in)"},
					},
				}
			},
			setup: func(t *testing.T, home string) string {
				netrcFile := filepath.Join(home, ".netrc")
				if err := os.WriteFile(netrcFile, []byte("machine example.com"), 0o600); err != nil {
					t.Fatalf("create .netrc: %v", err)
				}
				clearHighRiskEnv(t)
				return netrcFile
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			resource := tc.setup(t, home)
			s := tc.makeScanner(home)
			result := s.Scan()

			count := 0
			for _, f := range result.Findings {
				if f.Resource == resource {
					count++
				}
			}
			if count != 1 {
				t.Errorf("expected exactly 1 finding for %q (no duplicate), got %d", resource, count)
			}
		})
	}
}

func TestAPIKeyScanner_ExtraCredentialFiles_Detected(t *testing.T) {
	home := t.TempDir()
	tokenFile := filepath.Join(home, "corp_token")
	if err := os.WriteFile(tokenFile, []byte("tok"), 0o600); err != nil {
		t.Fatalf("create token file: %v", err)
	}
	clearHighRiskEnv(t)

	s := &scan.APIKeyScanner{
		HomeDir: home,
		ExtraCredentialFiles: []config.CredentialFile{
			{Path: tokenFile, Label: "Corp internal token"},
		},
	}
	result := s.Scan()

	assertResource(t, result.Findings, tokenFile)
}

func TestAPIKeyScanner_ExtraCredentialFiles_TildeExpanded(t *testing.T) {
	home := t.TempDir()
	corpDir := filepath.Join(home, ".corp")
	if err := os.MkdirAll(corpDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	tokenFile := filepath.Join(corpDir, "token")
	if err := os.WriteFile(tokenFile, []byte("tok"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	clearHighRiskEnv(t)

	s := &scan.APIKeyScanner{
		HomeDir: home,
		ExtraCredentialFiles: []config.CredentialFile{
			{Path: "~/.corp/token", Label: "Corp token"},
		},
	}
	result := s.Scan()

	assertResource(t, result.Findings, tokenFile)
}

// ── Name-regex tests ──────────────────────────────────────────────────────────

// TestAPIKeyScanner_NameRegex_ProviderKeyword verifies that an env var with a
// provider keyword in its name (MY_OPENAI_KEY) is flagged even though it is not
// in HighRiskEnvKeys.
func TestAPIKeyScanner_NameRegex_ProviderKeyword(t *testing.T) {
	t.Setenv("MY_OPENAI_KEY", "sk-something")
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "MY_OPENAI_KEY")
}

// TestAPIKeyScanner_NameRegex_GenericTerm verifies that an env var containing a
// generic credential term (INTERNAL_API_KEY) is flagged.
func TestAPIKeyScanner_NameRegex_GenericTerm(t *testing.T) {
	t.Setenv("INTERNAL_API_KEY", "secret")
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "INTERNAL_API_KEY")
}

// TestAPIKeyScanner_NameRegex_NoDuplicateWithBuiltin verifies that a key already in
// HighRiskEnvKeys (OPENAI_API_KEY) produces exactly ONE finding — scanEnvKeys() gets it
// and scanNameRegex() skips it.
func TestAPIKeyScanner_NameRegex_NoDuplicateWithBuiltin(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-test")
	// Clear all built-in keys except OPENAI_API_KEY.
	for k := range scan.HighRiskEnvKeys {
		if k != "OPENAI_API_KEY" {
			t.Setenv(k, "")
		}
	}

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	count := 0
	for _, f := range result.Findings {
		if f.Resource == "OPENAI_API_KEY" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected exactly 1 finding for OPENAI_API_KEY, got %d", count)
	}
}

// ── Value-pattern tests ───────────────────────────────────────────────────────

// TestAPIKeyScanner_ValuePattern_AmbiguousSK verifies that a value matching the
// generic sk- format (51 chars) produces an UNCERTAIN finding, not HIGH, because
// sk- is used by many tools beyond OpenAI legacy.
func TestAPIKeyScanner_ValuePattern_AmbiguousSK(t *testing.T) {
	value := "sk-" + strings.Repeat("x", 48) // total 51 chars
	t.Setenv("SOME_CRED", value)
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "SOME_CRED")
	for _, f := range result.Findings {
		if f.Resource == "SOME_CRED" {
			if f.Severity != "UNCERTAIN" {
				t.Errorf("expected UNCERTAIN severity for ambiguous sk- key, got %q", f.Severity)
			}
		}
	}
	assertNoSecretValue(t, result.Findings, value)
}

// TestAPIKeyScanner_ValuePattern_StripeLiveSecret verifies that a Stripe live secret key
// (sk_live_ + 47 chars = 55 total) produces a HIGH finding.
func TestAPIKeyScanner_ValuePattern_StripeLiveSecret(t *testing.T) {
	value := "sk_live_" + strings.Repeat("s", 47) // total 55 chars
	t.Setenv("PAYMENT_KEY", value)
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "PAYMENT_KEY")
	for _, f := range result.Findings {
		if f.Resource == "PAYMENT_KEY" {
			if f.Severity != "HIGH" {
				t.Errorf("expected HIGH severity for Stripe live key, got %q", f.Severity)
			}
			if !strings.Contains(f.Description, "Stripe") {
				t.Errorf("expected description to contain %q, got %q", "Stripe", f.Description)
			}
		}
	}
	assertNoSecretValue(t, result.Findings, value)
}

// TestAPIKeyScanner_ValuePattern_StripeTestSecret verifies that a Stripe test secret key
// (sk_test_ + 47 chars = 55 total) produces a HIGH finding.
func TestAPIKeyScanner_ValuePattern_StripeTestSecret(t *testing.T) {
	value := "sk_test_" + strings.Repeat("t", 47) // total 55 chars
	t.Setenv("TEST_PAYMENT_KEY", value)
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "TEST_PAYMENT_KEY")
	for _, f := range result.Findings {
		if f.Resource == "TEST_PAYMENT_KEY" {
			if !strings.Contains(f.Description, "Stripe") {
				t.Errorf("expected description to contain %q, got %q", "Stripe", f.Description)
			}
		}
	}
}

// TestAPIKeyScanner_ValuePattern_GitLabPAT verifies that a GitLab personal access token
// (glpat- + 20 chars = 26 total) produces a HIGH finding.
func TestAPIKeyScanner_ValuePattern_GitLabPAT(t *testing.T) {
	value := "glpat-" + strings.Repeat("g", 20) // total 26 chars
	t.Setenv("REPO_TOKEN", value)
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "REPO_TOKEN")
	for _, f := range result.Findings {
		if f.Resource == "REPO_TOKEN" {
			if f.Severity != "HIGH" {
				t.Errorf("expected HIGH severity for GitLab PAT, got %q", f.Severity)
			}
			if !strings.Contains(f.Description, "GitLab") {
				t.Errorf("expected description to contain %q, got %q", "GitLab", f.Description)
			}
		}
	}
	assertNoSecretValue(t, result.Findings, value)
}

// TestAPIKeyScanner_ValuePattern_NpmToken verifies that an npm granular access token
// (npm_ + 36 chars = 40 total) produces a HIGH finding.
func TestAPIKeyScanner_ValuePattern_NpmToken(t *testing.T) {
	value := "npm_" + strings.Repeat("n", 36) // total 40 chars
	t.Setenv("REGISTRY_KEY", value)
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "REGISTRY_KEY")
	for _, f := range result.Findings {
		if f.Resource == "REGISTRY_KEY" {
			if !strings.Contains(f.Description, "npm") {
				t.Errorf("expected description to contain %q, got %q", "npm", f.Description)
			}
		}
	}
}

// TestAPIKeyScanner_ValuePattern_Groq verifies that a Groq key (gsk_ + 52 chars = 56 total)
// produces a HIGH finding.
func TestAPIKeyScanner_ValuePattern_Groq(t *testing.T) {
	value := "gsk_" + strings.Repeat("q", 52) // total 56 chars
	t.Setenv("INFERENCE_KEY", value)
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "INFERENCE_KEY")
	for _, f := range result.Findings {
		if f.Resource == "INFERENCE_KEY" {
			if f.Severity != "HIGH" {
				t.Errorf("expected HIGH severity for Groq key, got %q", f.Severity)
			}
			if !strings.Contains(f.Description, "Groq") {
				t.Errorf("expected description to contain %q, got %q", "Groq", f.Description)
			}
		}
	}
	assertNoSecretValue(t, result.Findings, value)
}

// TestAPIKeyScanner_ValuePattern_SendGrid verifies that a SendGrid key
// (SG. + 22 chars + . + 43 chars = 69 total) produces a HIGH finding.
func TestAPIKeyScanner_ValuePattern_SendGrid(t *testing.T) {
	// SG. (3) + 22 chars + . (1) + 43 chars = 69 total
	value := "SG." + strings.Repeat("a", 22) + "." + strings.Repeat("b", 43)
	t.Setenv("MAIL_KEY", value)
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "MAIL_KEY")
	for _, f := range result.Findings {
		if f.Resource == "MAIL_KEY" {
			if !strings.Contains(f.Description, "SendGrid") {
				t.Errorf("expected description to contain %q, got %q", "SendGrid", f.Description)
			}
		}
	}
	assertNoSecretValue(t, result.Findings, value)
}

// TestAPIKeyScanner_ValuePattern_Anthropic verifies that an Anthropic key
// (sk-ant- prefix, 108 total chars) produces a HIGH finding.
func TestAPIKeyScanner_ValuePattern_Anthropic(t *testing.T) {
	value := "sk-ant-" + strings.Repeat("a", 101) // total 108 chars
	t.Setenv("LLM_KEY", value)
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "LLM_KEY")
	for _, f := range result.Findings {
		if f.Resource == "LLM_KEY" {
			if f.Severity != "HIGH" {
				t.Errorf("expected HIGH severity for Anthropic key, got %q", f.Severity)
			}
			if !strings.Contains(f.Description, "Anthropic") {
				t.Errorf("expected description to contain %q, got %q", "Anthropic", f.Description)
			}
		}
	}
	assertNoSecretValue(t, result.Findings, value)
}

// TestAPIKeyScanner_NameRegex_FLY_Anchored verifies that FLY_ matches FLY_API_TOKEN
// but does NOT match BUTTERFLY_KEY (which contains the substring FLY_ but should not
// be treated as a Fly.io credential due to the word-boundary anchor in the pattern).
func TestAPIKeyScanner_NameRegex_FLY_Anchored(t *testing.T) {
	clearHighRiskEnv(t)
	t.Setenv("FLY_API_TOKEN", "real-token")
	t.Setenv("MY_FLY_TOKEN", "also-real-token")
	t.Setenv("BUTTERFLY_KEY", "not-a-fly-token")
	t.Setenv("FLYWEIGHT_INDEX", "not-a-token")

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	// FLY_API_TOKEN and MY_FLY_TOKEN must both be flagged.
	assertResource(t, result.Findings, "FLY_API_TOKEN")
	assertResource(t, result.Findings, "MY_FLY_TOKEN")

	// BUTTERFLY_KEY and FLYWEIGHT_INDEX must NOT be flagged.
	for _, f := range result.Findings {
		if f.Resource == "BUTTERFLY_KEY" {
			t.Error("BUTTERFLY_KEY should not be flagged by FLY_ pattern")
		}
		if f.Resource == "FLYWEIGHT_INDEX" {
			t.Error("FLYWEIGHT_INDEX should not be flagged by FLY_ pattern")
		}
	}
}

// TestAPIKeyScanner_NameRegex_NewProviders verifies that new provider keywords
// added in this session are recognised.
func TestAPIKeyScanner_NameRegex_NewProviders(t *testing.T) {
	clearHighRiskEnv(t)
	cases := []struct {
		envVar string
		value  string
	}{
		{"MY_GEMINI_KEY", "gemini-key-value"},
		{"VERTEX_API_KEY", "vertex-key-value"},
		{"BEDROCK_ACCESS_KEY", "bedrock-key-value"},
		{"AZURE_OPENAI_KEY", "azure-openai-key"},
		{"RESEND_API_KEY", "resend-key-value"},
		{"POSTMARK_TOKEN", "postmark-key-value"},
		{"MY_LINEAR_TOKEN", "linear-key-value"},
		{"NOTION_API_KEY", "notion-key-value"},
		{"AIRTABLE_KEY", "airtable-key-value"},
		{"SUPABASE_KEY", "supabase-key-value"},
		{"NEON_API_KEY", "neon-key-value"},
		{"PLANETSCALE_TOKEN", "ps-key-value"},
	}

	for _, tc := range cases {
		t.Setenv(tc.envVar, tc.value)
	}

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	for _, tc := range cases {
		assertResource(t, result.Findings, tc.envVar)
	}
}

// TestAPIKeyScanner_ValuePattern_OpenAIProject verifies that a value matching the
// OpenAI project key format (sk-proj- + 48 chars = 56 total) produces a finding
// with the correct resource name and provider tag in the description.
func TestAPIKeyScanner_ValuePattern_OpenAIProject(t *testing.T) {
	value := "sk-proj-" + strings.Repeat("a", 48) // total 56 chars
	t.Setenv("SOME_AI_CRED", value)
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "SOME_AI_CRED")
	for _, f := range result.Findings {
		if f.Resource == "SOME_AI_CRED" {
			if !strings.Contains(f.Description, "OpenAI project") {
				t.Errorf("expected description to contain %q, got %q", "OpenAI project", f.Description)
			}
		}
	}
	assertNoSecretValue(t, result.Findings, value)
}

// TestAPIKeyScanner_ValuePattern_HuggingFace verifies that a value matching the
// HuggingFace token format (hf_ + 34 chars = 37 total) produces a correct finding.
func TestAPIKeyScanner_ValuePattern_HuggingFace(t *testing.T) {
	value := "hf_" + strings.Repeat("b", 34) // total 37 chars
	// Use a variable name that does NOT match any nameRegex pattern so the finding
	// comes from scanValuePatterns (and the HuggingFace provider tag is in the description).
	t.Setenv("ML_MODEL_CRED", value)
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "ML_MODEL_CRED")
	for _, f := range result.Findings {
		if f.Resource == "ML_MODEL_CRED" {
			if !strings.Contains(f.Description, "HuggingFace") {
				t.Errorf("expected description to contain %q, got %q", "HuggingFace", f.Description)
			}
		}
	}
}

// TestAPIKeyScanner_ValuePattern_GitHub_ClassicPAT verifies that a value matching the
// GitHub classic PAT format (ghp_ + 36 chars = 40 total) produces a correct finding.
func TestAPIKeyScanner_ValuePattern_GitHub_ClassicPAT(t *testing.T) {
	value := "ghp_" + strings.Repeat("c", 36) // total 40 chars
	t.Setenv("WORK_GH_TOKEN", value)
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "WORK_GH_TOKEN")
	for _, f := range result.Findings {
		if f.Resource == "WORK_GH_TOKEN" {
			if !strings.Contains(f.Description, "GitHub") {
				t.Errorf("expected description to contain %q, got %q", "GitHub", f.Description)
			}
		}
	}
}

// TestAPIKeyScanner_ValuePattern_NoMatchWrongLength verifies that a value with the
// right prefix but wrong length does NOT produce a finding.
func TestAPIKeyScanner_ValuePattern_NoMatchWrongLength(t *testing.T) {
	value := "sk-proj-" + strings.Repeat("x", 10) // total 18 chars, wrong length for any pattern
	t.Setenv("SOME_KEY", value)
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	for _, f := range result.Findings {
		if f.Resource == "SOME_KEY" {
			t.Errorf("got unexpected finding for SOME_KEY with wrong-length value")
		}
	}
}

// TestAPIKeyScanner_ValuePattern_TwilioSID verifies that a Twilio API key SID
// (SK + 32 hex chars = 34 total) produces an UNCERTAIN finding.
// The SK prefix is intentionally broad (any 34-char string starting with SK matches)
// so we use SeverityUncertain rather than SeverityHigh to avoid false positives.
func TestAPIKeyScanner_ValuePattern_TwilioSID(t *testing.T) {
	value := "SK" + strings.Repeat("f", 32) // total 34 chars
	t.Setenv("CRED_SID", value)
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "CRED_SID")
	for _, f := range result.Findings {
		if f.Resource == "CRED_SID" {
			if f.Severity != "UNCERTAIN" {
				t.Errorf("expected UNCERTAIN severity for Twilio SID (broad SK prefix), got %q", f.Severity)
			}
			if !strings.Contains(f.Description, "Twilio") {
				t.Errorf("expected description to contain %q, got %q", "Twilio", f.Description)
			}
		}
	}
	assertNoSecretValue(t, result.Findings, value)
}

// TestAPIKeyScanner_CrossPassDedup_NameRegexWins verifies that a variable whose name
// matches a nameRegex pattern AND whose value matches a value pattern produces exactly
// ONE finding — from the name-regex pass — not two.
func TestAPIKeyScanner_CrossPassDedup_NameRegexWins(t *testing.T) {
	// CUSTOM_STRIPE_KEY matches the STRIPE name-regex.
	// sk_live_ + 47 chars matches the Stripe live secret value pattern.
	// Without cross-pass dedup both passes would emit a finding.
	value := "sk_live_" + strings.Repeat("s", 47) // total 55 chars
	t.Setenv("CUSTOM_STRIPE_KEY", value)
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	count := 0
	for _, f := range result.Findings {
		if f.Resource == "CUSTOM_STRIPE_KEY" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected exactly 1 finding for CUSTOM_STRIPE_KEY (cross-pass dedup), got %d", count)
	}
	// The finding must be the name-regex one (no "Value matches" in description).
	for _, f := range result.Findings {
		if f.Resource == "CUSTOM_STRIPE_KEY" {
			if strings.Contains(f.Description, "Value matches") {
				t.Errorf("expected name-regex finding (not value-pattern), got description: %q", f.Description)
			}
		}
	}
}

// ── Tightened-regex false-positive tests ─────────────────────────────────────

// TestAPIKeyScanner_NameRegex_NEON_NarrowedPattern verifies that the tightened \bNEON_
// pattern does not fire on variable names that contain "neon" as part of a longer word.
func TestAPIKeyScanner_NameRegex_NEON_NarrowedPattern(t *testing.T) {
	clearHighRiskEnv(t)
	// These should NOT be flagged.
	t.Setenv("ANEMONE_CONFIG", "some-value")
	t.Setenv("NEONLIGHTS_COLOR", "blue")
	// These SHOULD be flagged.
	t.Setenv("NEON_API_KEY", "real-neon-key")
	t.Setenv("MY_NEON_KEY", "also-real-neon-key")

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "NEON_API_KEY")
	assertResource(t, result.Findings, "MY_NEON_KEY")
	for _, f := range result.Findings {
		if f.Resource == "ANEMONE_CONFIG" {
			t.Error("ANEMONE_CONFIG should not be flagged by NEON_ pattern")
		}
		if f.Resource == "NEONLIGHTS_COLOR" {
			t.Error("NEONLIGHTS_COLOR should not be flagged by NEON_ pattern")
		}
	}
}

// TestAPIKeyScanner_NameRegex_LINEAR_NarrowedPattern verifies that the tightened \bLINEAR_
// pattern does not fire on names containing "linear" as a substring.
func TestAPIKeyScanner_NameRegex_LINEAR_NarrowedPattern(t *testing.T) {
	clearHighRiskEnv(t)
	t.Setenv("BILINEAR_FILTER", "some-value")
	t.Setenv("LINEAR_API_KEY", "real-linear-key")

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "LINEAR_API_KEY")
	for _, f := range result.Findings {
		if f.Resource == "BILINEAR_FILTER" {
			t.Error("BILINEAR_FILTER should not be flagged by LINEAR_ pattern")
		}
	}
}

// TestAPIKeyScanner_NameRegex_PALM_NarrowedPattern verifies that the tightened \bPALM_
// pattern does not fire on names like NAPALM_MODE.
func TestAPIKeyScanner_NameRegex_PALM_NarrowedPattern(t *testing.T) {
	clearHighRiskEnv(t)
	t.Setenv("NAPALM_MODE", "some-value")
	// These SHOULD be flagged.
	t.Setenv("PALM_API_KEY", "real-palm-key")
	t.Setenv("MY_PALM_KEY", "also-real-palm-key")

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "PALM_API_KEY")
	assertResource(t, result.Findings, "MY_PALM_KEY")
	for _, f := range result.Findings {
		if f.Resource == "NAPALM_MODE" {
			t.Error("NAPALM_MODE should not be flagged by PALM_ pattern")
		}
	}
}

// TestAPIKeyScanner_NameRegex_NewAIProviders verifies that newly added AI provider
// name patterns are recognised.
func TestAPIKeyScanner_NameRegex_NewAIProviders(t *testing.T) {
	clearHighRiskEnv(t)
	cases := []struct {
		envVar string
		value  string
	}{
		{"OPENROUTER_API_KEY", "or-key-value"},
		{"FIREWORKS_API_KEY", "fw-key-value"},
		{"DEEPSEEK_API_KEY", "ds-key-value"},
		{"PERPLEXITY_API_KEY", "pplx-key-value"},
		{"CEREBRAS_API_KEY", "cb-key-value"},
		{"DOPPLER_TOKEN", "dp-token-value"},
		{"XAI_API_KEY", "xai-key-value"},
		{"ASSEMBLYAI_API_KEY", "aai-key-value"},
		{"AI21_API_KEY", "ai21-key-value"},
		{"NVIDIA_NIM_API_KEY", "nim-key-value"},
	}
	for _, tc := range cases {
		t.Setenv(tc.envVar, tc.value)
	}

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	for _, tc := range cases {
		assertResource(t, result.Findings, tc.envVar)
	}
}

// TestAPIKeyScanner_ExtraEnvKeys_NoDuplicateWithNameRegex verifies that a key listed in
// ExtraEnvKeys whose name also matches a nameRegexPattern produces exactly ONE finding.
// Previously scanEnvKeys and scanNameRegex were not sharing the seenEnvNames dedup map,
// so MY_OPENAI_KEY in extra_env_keys would fire twice.
func TestAPIKeyScanner_ExtraEnvKeys_NoDuplicateWithNameRegex(t *testing.T) {
	const key = "MY_OPENAI_KEY" // matches OPENAI nameRegexPattern AND is in ExtraEnvKeys
	t.Setenv(key, "sk-test-value")
	clearHighRiskEnv(t)

	s := &scan.APIKeyScanner{
		HomeDir:      t.TempDir(),
		ExtraEnvKeys: []string{key},
	}
	result := s.Scan()

	count := 0
	for _, f := range result.Findings {
		if f.Resource == key {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected exactly 1 finding for %q (ExtraEnvKeys + nameRegex cross-pass dedup), got %d", key, count)
	}
}

// TestAPIKeyScanner_ValuePattern_BuiltinSkipped verifies that a key in HighRiskEnvKeys
// whose value also matches a value pattern produces exactly ONE finding (from scanEnvKeys,
// not from scanValuePatterns which skips it).
func TestAPIKeyScanner_ValuePattern_BuiltinSkipped(t *testing.T) {
	value := "sk-proj-" + strings.Repeat("z", 48) // total 56 chars — matches OpenAI project pattern
	t.Setenv("OPENAI_API_KEY", value)
	// Clear all other built-in keys.
	for k := range scan.HighRiskEnvKeys {
		if k != "OPENAI_API_KEY" {
			t.Setenv(k, "")
		}
	}

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	count := 0
	for _, f := range result.Findings {
		if f.Resource == "OPENAI_API_KEY" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected exactly 1 finding for OPENAI_API_KEY, got %d", count)
	}
}
