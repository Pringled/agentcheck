package scan_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pringled/agentscan/internal/config"
	"github.com/Pringled/agentscan/internal/scan"
)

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
	// Unset all high-risk env keys and use an empty temp home dir so we can
	// assert zero findings cleanly without interference from the test runner's
	// real credential files.
	for key := range scan.HighRiskEnvKeys {
		t.Setenv(key, "")
	}

	s := &scan.APIKeyScanner{HomeDir: t.TempDir()}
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

	for key := range scan.HighRiskEnvKeys {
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

	for key := range scan.HighRiskEnvKeys {
		t.Setenv(key, "")
	}

	s := &scan.APIKeyScanner{HomeDir: home}
	result := s.Scan()

	assertNoSecretValue(t, result.Findings, secretContent)
	assertResource(t, result.Findings, credFile)
}

func TestAPIKeyScanner_NoCredentialFileNoFinding(t *testing.T) {
	home := t.TempDir() // empty home dir; no credential files

	for key := range scan.HighRiskEnvKeys {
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

	for key := range scan.HighRiskEnvKeys {
		t.Setenv(key, "")
	}

	s := &scan.APIKeyScanner{HomeDir: home}
	result := s.Scan()

	assertResource(t, result.Findings, gcloudDir)
}

func TestAPIKeyScanner_DescriptionContainsKeyName(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "ghp_testtoken")

	s := scan.NewAPIKeyScanner()
	result := s.Scan()

	for _, f := range result.Findings {
		if f.Resource == "GITHUB_TOKEN" {
			if !strings.Contains(f.Description, "GITHUB_TOKEN") {
				t.Errorf("description should mention key name GITHUB_TOKEN; got: %q", f.Description)
			}
			return
		}
	}
	t.Error("no finding for GITHUB_TOKEN")
}

func TestAPIKeyScanner_ExtraEnvKeys_Detected(t *testing.T) {
	const key = "CORP_INTERNAL_TOKEN"
	t.Setenv(key, "secret-value")
	// Clear all built-in keys so we only see the extra one.
	for k := range scan.HighRiskEnvKeys {
		t.Setenv(k, "")
	}

	s := &scan.APIKeyScanner{
		HomeDir:      t.TempDir(),
		ExtraEnvKeys: []string{key},
	}
	result := s.Scan()

	assertResource(t, result.Findings, key)
}

func TestAPIKeyScanner_ExtraEnvKeys_NotDuplicated(t *testing.T) {
	// If an extra key is already in the built-in set, it should not produce two findings.
	const key = "OPENAI_API_KEY"
	t.Setenv(key, "sk-test")
	for k := range scan.HighRiskEnvKeys {
		if k != key {
			t.Setenv(k, "")
		}
	}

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
		t.Errorf("expected exactly 1 finding for %q (no duplicate), got %d", key, count)
	}
}

func TestAPIKeyScanner_ExtraCredentialFiles_Detected(t *testing.T) {
	home := t.TempDir()
	// Create the extra credential file.
	tokenFile := filepath.Join(home, "corp_token")
	if err := os.WriteFile(tokenFile, []byte("tok"), 0o600); err != nil {
		t.Fatalf("create token file: %v", err)
	}
	// Clear built-in env keys to isolate.
	for k := range scan.HighRiskEnvKeys {
		t.Setenv(k, "")
	}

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
	// Create ~/.corp/token
	corpDir := filepath.Join(home, ".corp")
	if err := os.MkdirAll(corpDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	tokenFile := filepath.Join(corpDir, "token")
	if err := os.WriteFile(tokenFile, []byte("tok"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	for k := range scan.HighRiskEnvKeys {
		t.Setenv(k, "")
	}

	s := &scan.APIKeyScanner{
		HomeDir: home,
		ExtraCredentialFiles: []config.CredentialFile{
			{Path: "~/.corp/token", Label: "Corp token"},
		},
	}
	result := s.Scan()

	assertResource(t, result.Findings, tokenFile)
}

func TestAPIKeyScanner_ExtraEnvKeys_DuplicateInExtrasList(t *testing.T) {
	// Same key listed twice in ExtraEnvKeys must produce exactly one finding.
	const key = "CORP_INTERNAL_TOKEN"
	t.Setenv(key, "secret-value")
	for k := range scan.HighRiskEnvKeys {
		t.Setenv(k, "")
	}

	s := &scan.APIKeyScanner{
		HomeDir:      t.TempDir(),
		ExtraEnvKeys: []string{key, key}, // deliberate duplicate
	}
	result := s.Scan()

	count := 0
	for _, f := range result.Findings {
		if f.Resource == key {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected exactly 1 finding for duplicate extra key %q, got %d", key, count)
	}
}

func TestAPIKeyScanner_ExtraCredentialFiles_DuplicateInExtrasList(t *testing.T) {
	// Same path listed twice in ExtraCredentialFiles must produce exactly one finding.
	home := t.TempDir()
	tokenFile := filepath.Join(home, "corp_token")
	if err := os.WriteFile(tokenFile, []byte("tok"), 0o600); err != nil {
		t.Fatalf("create token file: %v", err)
	}
	for k := range scan.HighRiskEnvKeys {
		t.Setenv(k, "")
	}

	s := &scan.APIKeyScanner{
		HomeDir: home,
		ExtraCredentialFiles: []config.CredentialFile{
			{Path: tokenFile, Label: "Corp internal token"},
			{Path: tokenFile, Label: "Corp internal token (duplicate)"}, // deliberate duplicate
		},
	}
	result := s.Scan()

	count := 0
	for _, f := range result.Findings {
		if f.Resource == tokenFile {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected exactly 1 finding for duplicate extra cred file %q, got %d", tokenFile, count)
	}
}
