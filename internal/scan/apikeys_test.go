package scan_test

import (
	"os"
	"path/filepath"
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
