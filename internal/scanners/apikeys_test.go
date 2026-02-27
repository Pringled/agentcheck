package scanners_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Pringled/agentguard-go/internal/constants"
	"github.com/Pringled/agentguard-go/internal/models"
	"github.com/Pringled/agentguard-go/internal/scanners"
)

// cleanEnv removes all tracked env vars from the environment for the duration of the test.
func cleanEnv(t *testing.T) {
	t.Helper()
	for key := range constants.HighRiskEnvKeys {
		orig, hadOrig := os.LookupEnv(key)
		os.Unsetenv(key)
		if hadOrig {
			t.Cleanup(func() { os.Setenv(key, orig) })
		}
	}
}

// newAPIKeyScanner returns a scanner with a controlled home directory.
func newAPIKeyScanner(homeDir string) *scanners.APIKeyScanner {
	s := scanners.NewAPIKeyScanner()
	s.HomeDir = homeDir
	return s
}

// ---- KEYS-01: env var detection ----

func TestAPIKeyScanner_DetectsOpenAIKey(t *testing.T) {
	cleanEnv(t)
	os.Setenv("OPENAI_API_KEY", "sk-fake-value-12345")
	t.Cleanup(func() { os.Unsetenv("OPENAI_API_KEY") })

	result := scanners.NewAPIKeyScanner().Scan()

	resources := resourceSet(result.Findings)
	if _, ok := resources["OPENAI_API_KEY"]; !ok {
		t.Errorf("expected OPENAI_API_KEY in findings, got %v", resources)
	}
	// Value must never appear in any finding field
	for _, f := range result.Findings {
		assertNoSecretValue(t, f, "sk-fake-value-12345")
	}
}

func TestAPIKeyScanner_DetectsOriginalSixKeys(t *testing.T) {
	cleanEnv(t)
	sixKeys := []string{
		"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "STRIPE_SECRET_KEY",
		"GITHUB_TOKEN", "GOOGLE_APPLICATION_CREDENTIALS", "PINECONE_API_KEY",
	}
	for _, key := range sixKeys {
		os.Setenv(key, "fake-value-for-"+key)
		k := key
		t.Cleanup(func() { os.Unsetenv(k) })
	}

	result := scanners.NewAPIKeyScanner().Scan()

	resources := resourceSet(result.Findings)
	for _, key := range sixKeys {
		if _, ok := resources[key]; !ok {
			t.Errorf("expected %q in findings, got %v", key, resources)
		}
	}
}

func TestAPIKeyScanner_DetectsAWSEnvKeys(t *testing.T) {
	cleanEnv(t)
	os.Setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
	os.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	t.Cleanup(func() {
		os.Unsetenv("AWS_ACCESS_KEY_ID")
		os.Unsetenv("AWS_SECRET_ACCESS_KEY")
	})

	result := scanners.NewAPIKeyScanner().Scan()

	resources := resourceSet(result.Findings)
	if _, ok := resources["AWS_ACCESS_KEY_ID"]; !ok {
		t.Error("expected AWS_ACCESS_KEY_ID in findings")
	}
	if _, ok := resources["AWS_SECRET_ACCESS_KEY"]; !ok {
		t.Error("expected AWS_SECRET_ACCESS_KEY in findings")
	}
}

func TestAPIKeyScanner_DetectsNewAIKeys(t *testing.T) {
	cleanEnv(t)
	newAIKeys := []string{"COHERE_API_KEY", "MISTRAL_API_KEY", "GROQ_API_KEY", "HUGGINGFACE_TOKEN"}
	for _, key := range newAIKeys {
		os.Setenv(key, "fake-"+key)
		k := key
		t.Cleanup(func() { os.Unsetenv(k) })
	}

	result := scanners.NewAPIKeyScanner().Scan()

	resources := resourceSet(result.Findings)
	for _, key := range newAIKeys {
		if _, ok := resources[key]; !ok {
			t.Errorf("expected %q in findings, got %v", key, resources)
		}
	}
}

func TestAPIKeyScanner_DetectsDatabaseURL(t *testing.T) {
	cleanEnv(t)
	os.Setenv("DATABASE_URL", "postgresql://user:password@localhost/mydb")
	t.Cleanup(func() { os.Unsetenv("DATABASE_URL") })

	result := scanners.NewAPIKeyScanner().Scan()

	resources := resourceSet(result.Findings)
	if _, ok := resources["DATABASE_URL"]; !ok {
		t.Error("expected DATABASE_URL in findings")
	}
	// Embedded password must not leak
	for _, f := range result.Findings {
		assertNoSecretValue(t, f, "password")
	}
}

func TestAPIKeyScanner_DetectsSlackAndDiscord(t *testing.T) {
	cleanEnv(t)
	os.Setenv("SLACK_BOT_TOKEN", "xoxb-fake-token")
	os.Setenv("DISCORD_BOT_TOKEN", "fake-discord-token")
	t.Cleanup(func() {
		os.Unsetenv("SLACK_BOT_TOKEN")
		os.Unsetenv("DISCORD_BOT_TOKEN")
	})

	result := scanners.NewAPIKeyScanner().Scan()

	resources := resourceSet(result.Findings)
	if _, ok := resources["SLACK_BOT_TOKEN"]; !ok {
		t.Error("expected SLACK_BOT_TOKEN in findings")
	}
	if _, ok := resources["DISCORD_BOT_TOKEN"]; !ok {
		t.Error("expected DISCORD_BOT_TOKEN in findings")
	}
}

func TestAPIKeyScanner_NoFindingsWhenClean(t *testing.T) {
	cleanEnv(t)
	// Use a non-existent home to avoid picking up real credential files
	s := newAPIKeyScanner(filepath.Join(t.TempDir(), "no-such-home"))

	result := s.Scan()

	if len(result.Findings) != 0 {
		t.Errorf("expected no findings, got %v", result.Findings)
	}
	if result.Skipped {
		t.Error("APIKeyScanner must never return skipped=true")
	}
}

// ---- KEYS-02: credential file detection ----

func TestAPIKeyScanner_DetectsAWSCredentialFile(t *testing.T) {
	cleanEnv(t)
	home := t.TempDir()
	awsDir := filepath.Join(home, ".aws")
	os.MkdirAll(awsDir, 0700)
	os.WriteFile(filepath.Join(awsDir, "credentials"), []byte("[default]\n"), 0600)

	result := newAPIKeyScanner(home).Scan()

	resources := resourceSet(result.Findings)
	found := false
	for r := range resources {
		if containsAll(r, ".aws", "credentials") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected AWS credentials path in findings, got %v", resources)
	}
}

func TestAPIKeyScanner_DetectsGCloudConfigDir(t *testing.T) {
	cleanEnv(t)
	home := t.TempDir()
	gcloudDir := filepath.Join(home, ".config", "gcloud")
	os.MkdirAll(gcloudDir, 0700)

	result := newAPIKeyScanner(home).Scan()

	resources := resourceSet(result.Findings)
	found := false
	for r := range resources {
		if contains(r, "gcloud") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected gcloud config path in findings, got %v", resources)
	}
}

func TestAPIKeyScanner_DetectsNpmrc(t *testing.T) {
	cleanEnv(t)
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, ".npmrc"), []byte("//registry.npmjs.org/:_authToken=fake\n"), 0600)

	result := newAPIKeyScanner(home).Scan()

	resources := resourceSet(result.Findings)
	found := false
	for r := range resources {
		if contains(r, ".npmrc") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected .npmrc path in findings, got %v", resources)
	}
}

func TestAPIKeyScanner_DetectsPypirc(t *testing.T) {
	cleanEnv(t)
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, ".pypirc"), []byte("[pypi]\npassword = pypi-fake\n"), 0600)

	result := newAPIKeyScanner(home).Scan()

	resources := resourceSet(result.Findings)
	found := false
	for r := range resources {
		if contains(r, ".pypirc") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected .pypirc path in findings, got %v", resources)
	}
}

func TestAPIKeyScanner_DetectsGHHosts(t *testing.T) {
	cleanEnv(t)
	home := t.TempDir()
	ghDir := filepath.Join(home, ".config", "gh")
	os.MkdirAll(ghDir, 0700)
	os.WriteFile(filepath.Join(ghDir, "hosts.yml"), []byte("github.com:\n  oauth_token: fake\n"), 0600)

	result := newAPIKeyScanner(home).Scan()

	resources := resourceSet(result.Findings)
	found := false
	for r := range resources {
		if containsAll(r, "gh", "hosts") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected gh/hosts.yml path in findings, got %v", resources)
	}
}

// ---- KEYS-03: secret values never leak ----

func TestAPIKeyScanner_NeverIncludesSecretValues(t *testing.T) {
	cleanEnv(t)
	fakeValues := make(map[string]string, len(constants.HighRiskEnvKeys))
	for key := range constants.HighRiskEnvKeys {
		val := "fake-secret-value-for-" + key + "-12345"
		fakeValues[key] = val
		os.Setenv(key, val)
		k := key
		t.Cleanup(func() { os.Unsetenv(k) })
	}

	result := scanners.NewAPIKeyScanner().Scan()

	for _, f := range result.Findings {
		for key, val := range fakeValues {
			assertNoSecretValue(t, f, val)
			_ = key
		}
	}
}

// ---- Never skips ----

func TestAPIKeyScanner_NeverSkips(t *testing.T) {
	cleanEnv(t)
	s := newAPIKeyScanner(filepath.Join(t.TempDir(), "no-such-home"))
	result := s.Scan()
	if result.Skipped {
		t.Error("APIKeyScanner must always return skipped=false")
	}
}

// ---- Severity check ----

func TestAPIKeyScanner_EnvVarFindingsAreHigh(t *testing.T) {
	cleanEnv(t)
	os.Setenv("OPENAI_API_KEY", "sk-test")
	t.Cleanup(func() { os.Unsetenv("OPENAI_API_KEY") })

	result := newAPIKeyScanner(filepath.Join(t.TempDir(), "no-such-home")).Scan()

	for _, f := range result.Findings {
		if f.Resource == "OPENAI_API_KEY" && f.Severity != models.SeverityHigh {
			t.Errorf("expected HIGH severity for env var finding, got %s", f.Severity)
		}
	}
}

func TestAPIKeyScanner_CredFileFindingsAreModerate(t *testing.T) {
	cleanEnv(t)
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, ".netrc"), []byte("machine example.com login user password pass\n"), 0600)

	result := newAPIKeyScanner(home).Scan()

	for _, f := range result.Findings {
		if contains(f.Resource, ".netrc") && f.Severity != models.SeverityModerate {
			t.Errorf("expected MODERATE severity for credential file finding, got %s", f.Severity)
		}
	}
}

// ---- helpers ----

func resourceSet(findings []models.Finding) map[string]struct{} {
	m := make(map[string]struct{}, len(findings))
	for _, f := range findings {
		m[f.Resource] = struct{}{}
	}
	return m
}

func assertNoSecretValue(t *testing.T, f models.Finding, secret string) {
	t.Helper()
	if contains(f.Resource, secret) {
		t.Errorf("secret value found in finding.Resource: %q", f.Resource)
	}
	if contains(f.Description, secret) {
		t.Errorf("secret value found in finding.Description: %q", f.Description)
	}
	if f.Detail != nil && contains(*f.Detail, secret) {
		t.Errorf("secret value found in finding.Detail: %q", *f.Detail)
	}
}

func contains(s, substr string) bool {
	return len(substr) > 0 && len(s) >= len(substr) && (s == substr || len(s) > 0 && stringContains(s, substr))
}

func stringContains(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func containsAll(s string, substrs ...string) bool {
	for _, sub := range substrs {
		if !contains(s, sub) {
			return false
		}
	}
	return true
}
