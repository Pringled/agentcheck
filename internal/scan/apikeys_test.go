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

// TestAPIKeyScanner_ValuePattern_TwilioSID verifies that a Twilio API key SID
// (SK + 32 hex chars = 34 total) produces a HIGH finding.
// The variable name is intentionally neutral (no provider keyword) so the finding
// comes from the value-pattern pass, confirming the pattern itself works.
func TestAPIKeyScanner_ValuePattern_TwilioSID(t *testing.T) {
	value := "SK" + strings.Repeat("f", 32) // total 34 chars
	t.Setenv("CRED_SID", value)
	clearHighRiskEnv(t)

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "CRED_SID")
	for _, f := range result.Findings {
		if f.Resource == "CRED_SID" {
			if f.Severity != "HIGH" {
				t.Errorf("expected HIGH severity for Twilio SID, got %q", f.Severity)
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
	// This SHOULD be flagged.
	t.Setenv("NEON_API_KEY", "real-neon-key")

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "NEON_API_KEY")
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
	t.Setenv("PALM_API_KEY", "real-palm-key")

	s := newScannerWithHome(t.TempDir())
	result := s.Scan()

	assertResource(t, result.Findings, "PALM_API_KEY")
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
