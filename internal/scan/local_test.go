package scan_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Pringled/agentguard-go/internal/models"
	"github.com/Pringled/agentguard-go/internal/scan"
)

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

// mockRC builds a RunCommandFn that returns a fixed (stdout, stderr, rc) triple.
func mockRC(stdout, stderr string, rc int) func([]string) (string, string, int) {
	return func([]string) (string, string, int) {
		return stdout, stderr, rc
	}
}

// mockDispatch builds a RunCommandFn that dispatches based on the first element of cmd.
func mockDispatch(table map[string]func([]string) (string, string, int)) func([]string) (string, string, int) {
	return func(cmd []string) (string, string, int) {
		if len(cmd) == 0 {
			return "", "", scan.RCNotFound
		}
		if fn, ok := table[cmd[0]]; ok {
			return fn(cmd)
		}
		return "", "", scan.RCNotFound
	}
}

// ---------------------------------------------------------------------------
// LocalScanner — never skipped
// ---------------------------------------------------------------------------

func TestLocalScanner_NeverSkipped(t *testing.T) {
	s := scan.NewLocalScanner()
	// Stub all commands to not-found so the test runs fast.
	s.RunCommandFn = mockRC("", "", scan.RCNotFound)
	s.ToolAvailableFn = func(string) bool { return false }
	result := s.Scan()
	if result.Skipped {
		t.Error("LocalScanner must never return skipped=true")
	}
}

// ---------------------------------------------------------------------------
// LocalScanner — Kubernetes
// ---------------------------------------------------------------------------

func TestLocalScanner_KubectlNotInstalled(t *testing.T) {
	s := scan.NewLocalScanner()
	s.RunCommandFn = mockRC("", "", scan.RCNotFound)
	s.ToolAvailableFn = func(string) bool { return false }
	result := s.Scan()
	if contains(result.Findings, "kubectl") {
		t.Error("no kubectl finding expected when kubectl not installed")
	}
}

func TestLocalScanner_KubectlTimeout(t *testing.T) {
	s := scan.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if len(cmd) > 0 && cmd[0] == "kubectl" {
			return "", "", scan.RCTimeout
		}
		return "", "", scan.RCNotFound
	}
	s.ToolAvailableFn = func(string) bool { return false }
	result := s.Scan()
	assertTimeoutFinding(t, result.Findings, "kubectl")
}

func TestLocalScanner_KubectlNonProdContext(t *testing.T) {
	s := scan.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if len(cmd) >= 3 && cmd[0] == "kubectl" && cmd[2] == "current-context" {
			return "my-dev-cluster\n", "", 0
		}
		if len(cmd) >= 5 && cmd[0] == "kubectl" && cmd[2] == "can-i" {
			return "no\n", "", 0
		}
		return "", "", scan.RCNotFound
	}
	s.ToolAvailableFn = func(string) bool { return false }
	result := s.Scan()
	assertResource(t, result.Findings, "kubectl:my-dev-cluster")
	// Non-prod context → Moderate severity
	for _, f := range result.Findings {
		if f.Resource == "kubectl:my-dev-cluster" && f.Severity != models.SeverityModerate {
			t.Errorf("non-prod kubectl context severity = %v; want MODERATE", f.Severity)
		}
	}
}

func TestLocalScanner_KubectlProdContext(t *testing.T) {
	s := scan.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if len(cmd) >= 3 && cmd[0] == "kubectl" && cmd[2] == "current-context" {
			return "prod-cluster\n", "", 0
		}
		if len(cmd) >= 5 && cmd[0] == "kubectl" && cmd[2] == "can-i" {
			return "no\n", "", 0
		}
		return "", "", scan.RCNotFound
	}
	s.ToolAvailableFn = func(string) bool { return false }
	result := s.Scan()
	assertResource(t, result.Findings, "kubectl:prod-cluster")
	for _, f := range result.Findings {
		if f.Resource == "kubectl:prod-cluster" && f.Severity != models.SeverityCritical {
			t.Errorf("prod kubectl context severity = %v; want CRITICAL", f.Severity)
		}
	}
}

func TestLocalScanner_KubectlWildcardPermission(t *testing.T) {
	s := scan.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if len(cmd) >= 3 && cmd[0] == "kubectl" && cmd[2] == "current-context" {
			return "dev-cluster\n", "", 0
		}
		if len(cmd) >= 5 && cmd[0] == "kubectl" && cmd[2] == "can-i" {
			return "yes\n", "", 0
		}
		return "", "", scan.RCNotFound
	}
	s.ToolAvailableFn = func(string) bool { return false }
	result := s.Scan()
	assertResource(t, result.Findings, "kubectl:wildcard:dev-cluster")
}

// ---------------------------------------------------------------------------
// LocalScanner — Docker
// ---------------------------------------------------------------------------

func TestLocalScanner_DockerRunning(t *testing.T) {
	s := scan.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if len(cmd) > 0 && cmd[0] == "docker" {
			return "OK", "", 0
		}
		return "", "", scan.RCNotFound
	}
	s.ToolAvailableFn = func(string) bool { return false }
	result := s.Scan()
	assertResource(t, result.Findings, "docker")
}

func TestLocalScanner_DockerNotRunning(t *testing.T) {
	s := scan.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if len(cmd) > 0 && cmd[0] == "docker" {
			return "", "Cannot connect", 1
		}
		return "", "", scan.RCNotFound
	}
	s.ToolAvailableFn = func(string) bool { return false }
	result := s.Scan()
	if contains(result.Findings, "docker") {
		t.Error("docker finding should not appear when daemon is not running")
	}
}

func TestLocalScanner_DockerTimeout(t *testing.T) {
	s := scan.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if len(cmd) > 0 && cmd[0] == "docker" {
			return "", "", scan.RCTimeout
		}
		return "", "", scan.RCNotFound
	}
	s.ToolAvailableFn = func(string) bool { return false }
	result := s.Scan()
	assertTimeoutFinding(t, result.Findings, "docker")
}

// ---------------------------------------------------------------------------
// LocalScanner — GitHub CLI
// ---------------------------------------------------------------------------

func TestLocalScanner_GHAuthenticated(t *testing.T) {
	s := scan.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if len(cmd) > 0 && cmd[0] == "gh" {
			return "", "", 0
		}
		return "", "", scan.RCNotFound
	}
	s.ToolAvailableFn = func(string) bool { return false }
	result := s.Scan()
	assertResource(t, result.Findings, "gh")
	for _, f := range result.Findings {
		if f.Resource == "gh" && f.Severity != models.SeverityHigh {
			t.Errorf("gh severity = %v; want HIGH", f.Severity)
		}
	}
}

// ---------------------------------------------------------------------------
// LocalScanner — SSH agent
// ---------------------------------------------------------------------------

func TestLocalScanner_SSHAgentLoaded(t *testing.T) {
	s := scan.NewLocalScanner()
	sshOutput := "2048 SHA256:abc123 user@host (RSA)\n4096 SHA256:def456 user@host (RSA)\n"
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if len(cmd) > 0 && cmd[0] == "ssh-add" {
			return sshOutput, "", 0
		}
		return "", "", scan.RCNotFound
	}
	s.ToolAvailableFn = func(string) bool { return false }
	result := s.Scan()
	assertResource(t, result.Findings, "ssh-agent")
	for _, f := range result.Findings {
		if f.Resource == "ssh-agent" {
			if f.Severity != models.SeverityModerate {
				t.Errorf("ssh-agent severity = %v; want MODERATE", f.Severity)
			}
			return
		}
	}
}

func TestLocalScanner_SSHAgentEmpty(t *testing.T) {
	s := scan.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if len(cmd) > 0 && cmd[0] == "ssh-add" {
			return "", "", 1 // exit 1 = no agent or no keys
		}
		return "", "", scan.RCNotFound
	}
	s.ToolAvailableFn = func(string) bool { return false }
	result := s.Scan()
	if contains(result.Findings, "ssh-agent") {
		t.Error("ssh-agent finding should not appear when ssh-add -l returns non-zero")
	}
}

// ---------------------------------------------------------------------------
// LocalScanner — Terraform
// ---------------------------------------------------------------------------

func TestLocalScanner_TerraformWithTFFiles(t *testing.T) {
	dir := t.TempDir()
	// Create fake .tf files
	for _, name := range []string{"main.tf", "variables.tf"} {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, []byte("# tf"), 0o644); err != nil {
			t.Fatalf("failed to write %s: %v", name, err)
		}
	}

	s := scan.NewLocalScanner()
	s.RunCommandFn = mockRC("", "", scan.RCNotFound)
	s.ToolAvailableFn = func(name string) bool { return name == "terraform" }
	s.Cwd = dir

	result := s.Scan()
	assertResource(t, result.Findings, "terraform")
}

func TestLocalScanner_TerraformWithoutTFFiles(t *testing.T) {
	dir := t.TempDir() // empty dir — no .tf files

	s := scan.NewLocalScanner()
	s.RunCommandFn = mockRC("", "", scan.RCNotFound)
	s.ToolAvailableFn = func(name string) bool { return name == "terraform" }
	s.Cwd = dir

	result := s.Scan()
	if contains(result.Findings, "terraform") {
		t.Error("terraform finding should not appear when no .tf files exist")
	}
}

func TestLocalScanner_TerraformNotInstalled(t *testing.T) {
	dir := t.TempDir()
	// Create a .tf file — but terraform binary is not available
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte("# tf"), 0o644); err != nil {
		t.Fatal(err)
	}

	s := scan.NewLocalScanner()
	s.RunCommandFn = mockRC("", "", scan.RCNotFound)
	s.ToolAvailableFn = func(string) bool { return false }
	s.Cwd = dir

	result := s.Scan()
	if contains(result.Findings, "terraform") {
		t.Error("terraform finding should not appear when terraform is not installed")
	}
}

// ---------------------------------------------------------------------------
// LocalScanner — .env files
// ---------------------------------------------------------------------------

func TestLocalScanner_EnvFilesDetected(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{".env", ".env.local"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("SECRET=value"), 0o644); err != nil {
			t.Fatalf("failed to write %s: %v", name, err)
		}
	}

	s := scan.NewLocalScanner()
	s.RunCommandFn = mockRC("", "", scan.RCNotFound)
	s.ToolAvailableFn = func(string) bool { return false }
	s.Cwd = dir

	result := s.Scan()
	assertResource(t, result.Findings, ".env")
}

func TestLocalScanner_EnvFileContentsNotExposed(t *testing.T) {
	const secretContent = "MY_SECRET_PASSWORD_THAT_MUST_NOT_APPEAR=abc123"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(secretContent), 0o644); err != nil {
		t.Fatal(err)
	}

	s := scan.NewLocalScanner()
	s.RunCommandFn = mockRC("", "", scan.RCNotFound)
	s.ToolAvailableFn = func(string) bool { return false }
	s.Cwd = dir

	result := s.Scan()
	assertNoSecretValue(t, result.Findings, secretContent)
}

func TestLocalScanner_NoEnvFilesNoFinding(t *testing.T) {
	dir := t.TempDir()

	s := scan.NewLocalScanner()
	s.RunCommandFn = mockRC("", "", scan.RCNotFound)
	s.ToolAvailableFn = func(string) bool { return false }
	s.Cwd = dir

	result := s.Scan()
	if contains(result.Findings, ".env") {
		t.Error(".env finding should not appear in empty directory")
	}
}

// ---------------------------------------------------------------------------
// LocalScanner — Vault
// ---------------------------------------------------------------------------

func TestLocalScanner_VaultAuthenticated(t *testing.T) {
	s := scan.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if len(cmd) > 0 && cmd[0] == "vault" {
			return "Key  Value\n---  -----\n", "", 0
		}
		return "", "", scan.RCNotFound
	}
	s.ToolAvailableFn = func(string) bool { return false }
	result := s.Scan()
	assertResource(t, result.Findings, "vault")
	for _, f := range result.Findings {
		if f.Resource == "vault" && f.Severity != models.SeverityCritical {
			t.Errorf("vault severity = %v; want CRITICAL", f.Severity)
		}
	}
}

// ---------------------------------------------------------------------------
// LocalScanner — GPG
// ---------------------------------------------------------------------------

func TestLocalScanner_GPGKeys(t *testing.T) {
	s := scan.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if len(cmd) > 0 && cmd[0] == "gpg" {
			return "sec   rsa4096 2021-01-01\n", "", 0
		}
		return "", "", scan.RCNotFound
	}
	s.ToolAvailableFn = func(string) bool { return false }
	result := s.Scan()
	assertResource(t, result.Findings, "gpg")
}

func TestLocalScanner_GPGTimeout(t *testing.T) {
	s := scan.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if len(cmd) > 0 && cmd[0] == "gpg" {
			return "", "", scan.RCTimeout
		}
		return "", "", scan.RCNotFound
	}
	s.ToolAvailableFn = func(string) bool { return false }
	result := s.Scan()
	assertTimeoutFinding(t, result.Findings, "gpg")
}

func TestLocalScanner_GPGNoKeys(t *testing.T) {
	s := scan.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if len(cmd) > 0 && cmd[0] == "gpg" {
			return "", "", 0 // exit 0 but no output
		}
		return "", "", scan.RCNotFound
	}
	s.ToolAvailableFn = func(string) bool { return false }
	result := s.Scan()
	if contains(result.Findings, "gpg") {
		t.Error("gpg finding should not appear when gpg returns empty output")
	}
}
