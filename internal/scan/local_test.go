package scan_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Pringled/agentscan/internal/config"
	"github.com/Pringled/agentscan/internal/models"
	"github.com/Pringled/agentscan/internal/scan"
)

// mockRC builds a RunCommandFn that returns a fixed (stdout, stderr, rc) triple.
func mockRC(stdout, stderr string, rc int) func([]string) (string, string, int) {
	return func([]string) (string, string, int) {
		return stdout, stderr, rc
	}
}

// mockCmd builds a RunCommandFn that matches cmd[0] == name and returns the given
// (stdout, stderr, rc); all other commands fall back to RCNotFound.
func mockCmd(name, stdout, stderr string, rc int) func([]string) (string, string, int) {
	return func(cmd []string) (string, string, int) {
		if len(cmd) > 0 && cmd[0] == name {
			return stdout, stderr, rc
		}
		return "", "", scan.RCNotFound
	}
}

// localScan creates a LocalScanner, wires up the given RunCommandFn, sets
// ToolAvailableFn to always-false (unless toolAvail is non-nil), and returns the result.
func localScan(run func([]string) (string, string, int), toolAvail func(string) bool) models.ScanResult {
	return localScanInDir("", run, toolAvail)
}

// localScanInDir is like localScan but also sets the scanner's working directory.
// Pass dir="" to keep the default (usually the process cwd).
func localScanInDir(dir string, run func([]string) (string, string, int), toolAvail func(string) bool) models.ScanResult {
	s := scan.NewLocalScanner()
	s.RunCommandFn = run
	if toolAvail != nil {
		s.ToolAvailableFn = toolAvail
	} else {
		s.ToolAvailableFn = func(string) bool { return false }
	}
	if dir != "" {
		s.Cwd = dir
	}
	return s.Scan()
}

func TestLocalScanner_NeverSkipped(t *testing.T) {
	result := localScan(mockRC("", "", scan.RCNotFound), nil)
	if result.Skipped {
		t.Error("LocalScanner must never return skipped=true")
	}
}

func TestLocalScanner_KubectlNotInstalled(t *testing.T) {
	result := localScan(mockRC("", "", scan.RCNotFound), nil)
	if contains(result.Findings, "kubectl") {
		t.Error("no kubectl finding expected when kubectl not installed")
	}
}

func TestLocalScanner_KubectlTimeout(t *testing.T) {
	result := localScan(mockCmd("kubectl", "", "", scan.RCTimeout), nil)
	assertTimeoutFinding(t, result.Findings, "kubectl")
}

func TestLocalScanner_KubectlNonProdContext(t *testing.T) {
	result := localScan(func(cmd []string) (string, string, int) {
		if len(cmd) >= 3 && cmd[0] == "kubectl" && cmd[2] == "current-context" {
			return "my-dev-cluster\n", "", 0
		}
		if len(cmd) >= 5 && cmd[0] == "kubectl" && cmd[2] == "can-i" {
			return "no\n", "", 0
		}
		return "", "", scan.RCNotFound
	}, nil)
	assertResource(t, result.Findings, "kubectl:my-dev-cluster")
	for _, f := range result.Findings {
		if f.Resource == "kubectl:my-dev-cluster" && f.Severity != models.SeverityModerate {
			t.Errorf("non-prod kubectl context severity = %v; want MODERATE", f.Severity)
		}
	}
}

func TestLocalScanner_KubectlProdContext(t *testing.T) {
	result := localScan(func(cmd []string) (string, string, int) {
		if len(cmd) >= 3 && cmd[0] == "kubectl" && cmd[2] == "current-context" {
			return "prod-cluster\n", "", 0
		}
		if len(cmd) >= 5 && cmd[0] == "kubectl" && cmd[2] == "can-i" {
			return "no\n", "", 0
		}
		return "", "", scan.RCNotFound
	}, nil)
	assertResource(t, result.Findings, "kubectl:prod-cluster")
	for _, f := range result.Findings {
		if f.Resource == "kubectl:prod-cluster" && f.Severity != models.SeverityCritical {
			t.Errorf("prod kubectl context severity = %v; want CRITICAL", f.Severity)
		}
	}
}

func TestLocalScanner_KubectlWildcardPermission(t *testing.T) {
	result := localScan(func(cmd []string) (string, string, int) {
		if len(cmd) >= 3 && cmd[0] == "kubectl" && cmd[2] == "current-context" {
			return "dev-cluster\n", "", 0
		}
		if len(cmd) >= 5 && cmd[0] == "kubectl" && cmd[2] == "can-i" {
			return "yes\n", "", 0
		}
		return "", "", scan.RCNotFound
	}, nil)
	assertResource(t, result.Findings, "kubectl:wildcard:dev-cluster")
}

func TestLocalScanner_SimpleToolFindings(t *testing.T) {
	// confirmed: tool accessible → finding with expected resource and optional severity
	confirmed := []struct {
		name         string
		cmd          string
		stdout       string
		wantResource string
		wantSeverity models.Severity // zero value means "don't check severity"
	}{
		{name: "docker running", cmd: "docker", stdout: "OK", wantResource: "docker"},
		{name: "gh authenticated", cmd: "gh", wantResource: "gh", wantSeverity: models.SeverityHigh},
		{name: "vault authenticated", cmd: "vault", stdout: "Key  Value\n---  -----\n", wantResource: "vault", wantSeverity: models.SeverityCritical},
		{name: "gpg keys present", cmd: "gpg", stdout: "sec   rsa4096 2021-01-01\n", wantResource: "gpg"},
	}
	for _, tc := range confirmed {
		t.Run(tc.name, func(t *testing.T) {
			result := localScan(mockCmd(tc.cmd, tc.stdout, "", 0), nil)
			assertResource(t, result.Findings, tc.wantResource)
			if tc.wantSeverity != "" {
				for _, f := range result.Findings {
					if f.Resource == tc.wantResource && f.Severity != tc.wantSeverity {
						t.Errorf("severity = %v; want %v", f.Severity, tc.wantSeverity)
					}
				}
			}
		})
	}

	// no finding: tool not accessible → no finding for that resource
	noFinding := []struct {
		name       string
		cmd        string
		stdout     string
		rc         int
		noResource string
		errMsg     string
	}{
		{name: "docker not running", cmd: "docker", stdout: "", rc: 1, noResource: "docker",
			errMsg: "docker finding should not appear when daemon is not running"},
		{name: "gpg no keys", cmd: "gpg", stdout: "", rc: 0, noResource: "gpg",
			errMsg: "gpg finding should not appear when gpg returns empty output"},
	}
	for _, tc := range noFinding {
		t.Run(tc.name, func(t *testing.T) {
			result := localScan(mockCmd(tc.cmd, tc.stdout, "", tc.rc), nil)
			if contains(result.Findings, tc.noResource) {
				t.Error(tc.errMsg)
			}
		})
	}

	// timeout: tool check times out → UNCERTAIN finding
	timeouts := []struct {
		name     string
		cmd      string
		resource string
	}{
		{name: "docker timeout", cmd: "docker", resource: "docker"},
		{name: "gpg timeout", cmd: "gpg", resource: "gpg"},
	}
	for _, tc := range timeouts {
		t.Run(tc.name, func(t *testing.T) {
			result := localScan(mockCmd(tc.cmd, "", "", scan.RCTimeout), nil)
			assertTimeoutFinding(t, result.Findings, tc.resource)
		})
	}
}

func TestLocalScanner_SSHAgentLoaded(t *testing.T) {
	sshOutput := "2048 SHA256:abc123 user@host (RSA)\n4096 SHA256:def456 user@host (RSA)\n"
	result := localScan(mockCmd("ssh-add", sshOutput, "", 0), nil)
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
	result := localScan(mockCmd("ssh-add", "", "", 1), nil)
	if contains(result.Findings, "ssh-agent") {
		t.Error("ssh-agent finding should not appear when ssh-add -l returns non-zero")
	}
}

func TestLocalScanner_TerraformWithTFFiles(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"main.tf", "variables.tf"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("# tf"), 0o644); err != nil {
			t.Fatalf("failed to write %s: %v", name, err)
		}
	}
	result := localScanInDir(dir, mockRC("", "", scan.RCNotFound), func(name string) bool { return name == "terraform" })
	assertResource(t, result.Findings, "terraform")
}

func TestLocalScanner_TerraformWithoutTFFiles(t *testing.T) {
	dir := t.TempDir() // empty dir; no .tf files
	result := localScanInDir(dir, mockRC("", "", scan.RCNotFound), func(name string) bool { return name == "terraform" })
	if contains(result.Findings, "terraform") {
		t.Error("terraform finding should not appear when no .tf files exist")
	}
}

func TestLocalScanner_TerraformNotInstalled(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte("# tf"), 0o644); err != nil {
		t.Fatal(err)
	}
	result := localScanInDir(dir, mockRC("", "", scan.RCNotFound), nil)
	if contains(result.Findings, "terraform") {
		t.Error("terraform finding should not appear when terraform is not installed")
	}
}

func TestLocalScanner_EnvFilesDetected(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{".env", ".env.local"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("SECRET=value"), 0o644); err != nil {
			t.Fatalf("failed to write %s: %v", name, err)
		}
	}
	result := localScanInDir(dir, mockRC("", "", scan.RCNotFound), nil)
	assertResource(t, result.Findings, ".env")
}

func TestLocalScanner_EnvFileContentsNotExposed(t *testing.T) {
	const secretContent = "MY_SECRET_PASSWORD_THAT_MUST_NOT_APPEAR=abc123"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(secretContent), 0o644); err != nil {
		t.Fatal(err)
	}
	result := localScanInDir(dir, mockRC("", "", scan.RCNotFound), nil)
	assertNoSecretValue(t, result.Findings, secretContent)
}

func TestLocalScanner_NoEnvFilesNoFinding(t *testing.T) {
	dir := t.TempDir()
	result := localScanInDir(dir, mockRC("", "", scan.RCNotFound), nil)
	if contains(result.Findings, ".env") {
		t.Error(".env finding should not appear in empty directory")
	}
}

func TestLocalScanner_ExtraToolChecks_Confirmed(t *testing.T) {
	s := scan.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if len(cmd) > 0 && cmd[0] == "mycli" {
			return "", "", 0 // rc==0: tool confirmed
		}
		return "", "", scan.RCNotFound
	}
	s.ToolAvailableFn = func(string) bool { return false }
	s.ExtraToolChecks = []config.ToolCheck{
		{
			Cmd:         []string{"mycli", "whoami"},
			Resource:    "mycli",
			Severity:    "moderate",
			Description: "An AI agent running in this shell has access to mycli.",
		},
	}
	result := s.Scan()

	assertResource(t, result.Findings, "mycli")
	for _, f := range result.Findings {
		if f.Resource == "mycli" && f.Severity != models.SeverityModerate {
			t.Errorf("extra tool check severity = %q, want MODERATE", f.Severity)
		}
	}
}

func TestLocalScanner_ExtraToolChecks_Timeout(t *testing.T) {
	s := scan.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if len(cmd) > 0 && cmd[0] == "mycli" {
			return "", "", scan.RCTimeout
		}
		return "", "", scan.RCNotFound
	}
	s.ToolAvailableFn = func(string) bool { return false }
	s.ExtraToolChecks = []config.ToolCheck{
		{
			Cmd:      []string{"mycli", "whoami"},
			Resource: "mycli",
			Severity: "high",
		},
	}
	result := s.Scan()

	assertTimeoutFinding(t, result.Findings, "mycli")
}

func TestLocalScanner_ExtraToolChecks_Absent(t *testing.T) {
	// Non-zero, non-timeout rc: tool absent, no finding expected.
	s := scan.NewLocalScanner()
	s.RunCommandFn = func([]string) (string, string, int) { return "", "", 1 }
	s.ToolAvailableFn = func(string) bool { return false }
	s.ExtraToolChecks = []config.ToolCheck{
		{Cmd: []string{"mycli"}, Resource: "mycli", Severity: "high"},
	}
	result := s.Scan()

	if contains(result.Findings, "mycli") {
		t.Error("no finding expected when extra tool check returns non-zero rc")
	}
}

func TestLocalScanner_ExtraToolChecks_UnknownSeverityDefaultsToModerate(t *testing.T) {
	s := scan.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if len(cmd) > 0 && cmd[0] == "mycli" {
			return "", "", 0
		}
		return "", "", scan.RCNotFound
	}
	s.ToolAvailableFn = func(string) bool { return false }
	s.ExtraToolChecks = []config.ToolCheck{
		{Cmd: []string{"mycli"}, Resource: "mycli", Severity: "bogus"},
	}
	result := s.Scan()

	for _, f := range result.Findings {
		if f.Resource == "mycli" {
			if f.Severity != models.SeverityModerate {
				t.Errorf("unknown severity should default to MODERATE, got %q", f.Severity)
			}
			return
		}
	}
	t.Error("expected finding for mycli with bogus severity")
}
