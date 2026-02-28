package scan_test

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Pringled/agentguard-go/internal/scan"
)

// ---------------------------------------------------------------------------
// APIKeyScanner — HighRiskEnvKeys coverage
// ---------------------------------------------------------------------------

func TestAPIKeyScanner_HighRiskEnvKeysSliceContainsKnownKeys(t *testing.T) {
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
		if !slices.Contains(scan.HighRiskEnvKeys, key) {
			t.Errorf("HighRiskEnvKeys missing expected key: %q", key)
		}
	}
}

// ---------------------------------------------------------------------------
// APIKeyScanner — env-var detection
// ---------------------------------------------------------------------------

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
	// Unset all high-risk env keys for this subtest.
	for _, key := range scan.HighRiskEnvKeys {
		t.Setenv(key, "")
	}

	s := &scan.APIKeyScanner{HomeDir: "/nonexistent-home-path-xyz"}
	result := s.Scan()

	if result.Skipped {
		t.Error("APIKeyScanner must never return skipped=true")
	}
	// No env-key findings expected (credential file findings may still appear
	// on the test runner's system, but with a non-existent HomeDir they won't).
	for _, f := range result.Findings {
		if f.Resource == "OPENAI_API_KEY" || f.Resource == "STRIPE_SECRET_KEY" {
			t.Errorf("unexpected high-risk key finding for cleared env: %q", f.Resource)
		}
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

// ---------------------------------------------------------------------------
// APIKeyScanner — credential file detection
// ---------------------------------------------------------------------------

func TestAPIKeyScanner_DetectsCredentialFile(t *testing.T) {
	// Create a temp home dir with a fake .aws/credentials file.
	home := t.TempDir()
	awsDir := filepath.Join(home, ".aws")
	if err := os.MkdirAll(awsDir, 0o700); err != nil {
		t.Fatalf("failed to create .aws dir: %v", err)
	}
	credFile := filepath.Join(awsDir, "credentials")
	if err := os.WriteFile(credFile, []byte("[default]\naws_access_key_id=AKIAIOSFODNN7EXAMPLE\n"), 0o600); err != nil {
		t.Fatalf("failed to write credentials file: %v", err)
	}

	// Clear all env keys so only the file finding appears.
	for _, key := range scan.HighRiskEnvKeys {
		t.Setenv(key, "")
	}

	s := &scan.APIKeyScanner{HomeDir: home}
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

	for _, key := range scan.HighRiskEnvKeys {
		t.Setenv(key, "")
	}

	s := &scan.APIKeyScanner{HomeDir: home}
	result := s.Scan()

	assertNoSecretValue(t, result.Findings, secretContent)
	// The path itself must appear (presence detection is correct).
	assertResource(t, result.Findings, credFile)
}

func TestAPIKeyScanner_NoCredentialFileNoFinding(t *testing.T) {
	home := t.TempDir() // empty home dir — no credential files

	for _, key := range scan.HighRiskEnvKeys {
		t.Setenv(key, "")
	}

	s := &scan.APIKeyScanner{HomeDir: home}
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

	for _, key := range scan.HighRiskEnvKeys {
		t.Setenv(key, "")
	}

	s := &scan.APIKeyScanner{HomeDir: home}
	result := s.Scan()

	assertResource(t, result.Findings, gcloudDir)
}

// ---------------------------------------------------------------------------
// APIKeyScanner — never skipped
// ---------------------------------------------------------------------------

func TestAPIKeyScanner_NeverSkipped(t *testing.T) {
	s := scan.NewAPIKeyScanner()
	result := s.Scan()
	if result.Skipped {
		t.Error("APIKeyScanner.Scan() must never return skipped=true")
	}
}

func TestAPIKeyScanner_DescriptionContainsKeyName(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "ghp_testtoken")

	s := scan.NewAPIKeyScanner()
	result := s.Scan()

	for _, f := range result.Findings {
		if f.Resource == "GITHUB_TOKEN" {
			if !containsStr(f.Description, "GITHUB_TOKEN") {
				t.Errorf("description should mention key name GITHUB_TOKEN; got: %q", f.Description)
			}
			return
		}
	}
	t.Error("no finding for GITHUB_TOKEN")
}

// containsStr is a package-local helper (avoids conflict with the slice helper).
func containsStr(s, sub string) bool {
	return len(s) >= len(sub) && func() bool {
		for i := 0; i <= len(s)-len(sub); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	}()
}
