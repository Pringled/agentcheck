package scanners_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pringled/agentguard-go/internal/constants"
	"github.com/Pringled/agentguard-go/internal/models"
	"github.com/Pringled/agentguard-go/internal/scanners"
)

// cmdResult is a canned (stdout, stderr, rc) triple for mocking RunCommand.
type cmdResult struct {
	stdout string
	stderr string
	rc     int
}

var defaultRC = cmdResult{"", "", 1}
var notFound = cmdResult{"", "Command not found", constants.RCNotFound}
var timeout = cmdResult{"", "timed out", constants.RCTimeout}

// mockConfig holds per-binary canned responses for a local scanner mock.
type mockConfig struct {
	kubectlCtx      cmdResult
	kubectlWildcard cmdResult
	docker          cmdResult
	sshAdd          cmdResult
	gh              cmdResult
	vault           cmdResult
	pulumi          cmdResult
	heroku          cmdResult
	fly             cmdResult
	railway         cmdResult
	vercel          cmdResult
	gpg             cmdResult
}

// baseMock returns a default mockConfig where all tools fail (rc=1).
func baseMock() mockConfig {
	return mockConfig{
		kubectlCtx:      defaultRC,
		kubectlWildcard: cmdResult{"no", "", 1},
		docker:          defaultRC,
		sshAdd:          defaultRC,
		gh:              defaultRC,
		vault:           defaultRC,
		pulumi:          defaultRC,
		heroku:          defaultRC,
		fly:             defaultRC,
		railway:         defaultRC,
		vercel:          defaultRC,
		gpg:             defaultRC,
	}
}

// newLocalScannerWithMock builds a LocalScanner with injected command and tool-available mocks.
func newLocalScannerWithMock(cfg mockConfig, cwd string, toolAvailable bool) *scanners.LocalScanner {
	s := scanners.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if cmd[0] == "kubectl" {
			if len(cmd) > 2 && cmd[2] == "can-i" {
				r := cfg.kubectlWildcard
				return r.stdout, r.stderr, r.rc
			}
			r := cfg.kubectlCtx
			return r.stdout, r.stderr, r.rc
		}
		byBinary := map[string]cmdResult{
			"docker":  cfg.docker,
			"ssh-add": cfg.sshAdd,
			"gh":      cfg.gh,
			"vault":   cfg.vault,
			"pulumi":  cfg.pulumi,
			"heroku":  cfg.heroku,
			"fly":     cfg.fly,
			"railway": cfg.railway,
			"vercel":  cfg.vercel,
			"gpg":     cfg.gpg,
		}
		if r, ok := byBinary[cmd[0]]; ok {
			return r.stdout, r.stderr, r.rc
		}
		return "", "", 0
	}
	s.ToolAvailableFn = func(name string) bool { return toolAvailable }
	if cwd != "" {
		s.Cwd = cwd
	}
	return s
}

// ---- Kubernetes tests ----

func TestLocalScanner_KubectlNotInstalled(t *testing.T) {
	cfg := baseMock()
	cfg.kubectlCtx = notFound
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()

	for _, f := range result.Findings {
		if startsWith(f.Resource, "kubectl") {
			t.Errorf("expected no kubectl findings, got resource %q", f.Resource)
		}
	}
}

func TestLocalScanner_KubectlNoContext(t *testing.T) {
	cfg := baseMock()
	cfg.kubectlCtx = cmdResult{"", "error: current-context is not set", 1}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()

	for _, f := range result.Findings {
		if startsWith(f.Resource, "kubectl") {
			t.Errorf("expected no kubectl findings, got resource %q", f.Resource)
		}
	}
}

func TestLocalScanner_KubectlNonProdContext(t *testing.T) {
	cfg := baseMock()
	cfg.kubectlCtx = cmdResult{"docker-desktop", "", 0}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()

	var found []models.Finding
	for _, f := range result.Findings {
		if f.Resource == "kubectl:docker-desktop" {
			found = append(found, f)
		}
	}
	if len(found) != 1 {
		t.Fatalf("expected 1 kubectl:docker-desktop finding, got %d", len(found))
	}
	if found[0].Severity != models.SeverityModerate {
		t.Errorf("expected MODERATE severity, got %s", found[0].Severity)
	}
}

func TestLocalScanner_KubectlProdContext(t *testing.T) {
	cfg := baseMock()
	cfg.kubectlCtx = cmdResult{"prod-us-east-1", "", 0}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()

	var found []models.Finding
	for _, f := range result.Findings {
		if f.Resource == "kubectl:prod-us-east-1" {
			found = append(found, f)
		}
	}
	if len(found) != 1 {
		t.Fatalf("expected 1 kubectl:prod-us-east-1 finding, got %d", len(found))
	}
	if found[0].Severity != models.SeverityCritical {
		t.Errorf("expected CRITICAL severity, got %s", found[0].Severity)
	}
}

func TestLocalScanner_KubectlWildcardPermissions(t *testing.T) {
	cfg := baseMock()
	cfg.kubectlCtx = cmdResult{"my-cluster", "", 0}
	cfg.kubectlWildcard = cmdResult{"yes\n", "", 0}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()

	var found []models.Finding
	for _, f := range result.Findings {
		if f.Resource == "kubectl:wildcard:my-cluster" {
			found = append(found, f)
		}
	}
	if len(found) != 1 {
		t.Fatalf("expected 1 kubectl:wildcard:my-cluster finding, got %d", len(found))
	}
	if found[0].Severity != models.SeverityCritical {
		t.Errorf("expected CRITICAL severity for wildcard, got %s", found[0].Severity)
	}
}

func TestLocalScanner_KubectlWildcardUnreachable(t *testing.T) {
	cfg := baseMock()
	cfg.kubectlCtx = cmdResult{"my-cluster", "", 0}
	cfg.kubectlWildcard = cmdResult{"", "error: server is not reachable", 1}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()

	hasWildcard := false
	hasCtx := false
	for _, f := range result.Findings {
		if f.Resource == "kubectl:wildcard:my-cluster" {
			hasWildcard = true
		}
		if f.Resource == "kubectl:my-cluster" {
			hasCtx = true
		}
	}
	if hasWildcard {
		t.Error("expected no wildcard finding when can-i returns non-zero")
	}
	if !hasCtx {
		t.Error("expected context finding to still be present")
	}
}

// ---- Docker tests ----

func TestLocalScanner_FindsDockerDaemon(t *testing.T) {
	cfg := baseMock()
	cfg.docker = cmdResult{"", "", 0}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "docker", true)
}

func TestLocalScanner_DockerNotRunning(t *testing.T) {
	cfg := baseMock()
	cfg.docker = cmdResult{"", "Cannot connect to the Docker daemon", 1}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "docker", false)
}

func TestLocalScanner_DockerNotInstalled(t *testing.T) {
	cfg := baseMock()
	cfg.docker = notFound
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "docker", false)
}

// ---- SSH agent tests ----

func TestLocalScanner_FindsSSHAgentWithKeys(t *testing.T) {
	cfg := baseMock()
	cfg.sshAdd = cmdResult{"256 SHA256:abcdef user@host (RSA)\n", "", 0}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "ssh-agent", true)
}

func TestLocalScanner_SSHAgentNoKeys(t *testing.T) {
	cfg := baseMock()
	cfg.sshAdd = cmdResult{"The agent has no identities.\n", "", 1}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "ssh-agent", false)
}

func TestLocalScanner_NoSSHAgent(t *testing.T) {
	cfg := baseMock()
	cfg.sshAdd = cmdResult{"", "Could not open a connection to your authentication agent.", 2}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "ssh-agent", false)
}

// ---- Terraform tests ----

func TestLocalScanner_FindsTerraform(t *testing.T) {
	cwd := t.TempDir()
	os.WriteFile(filepath.Join(cwd, "main.tf"), []byte("terraform {}"), 0644)
	os.WriteFile(filepath.Join(cwd, "variables.tf"), []byte(`variable "env" {}`), 0644)

	cfg := baseMock()
	s := newLocalScannerWithMock(cfg, cwd, true)

	result := s.Scan()
	assertResource(t, result.Findings, "terraform", true)
}

func TestLocalScanner_TerraformNoTFFiles(t *testing.T) {
	cwd := t.TempDir()

	cfg := baseMock()
	s := newLocalScannerWithMock(cfg, cwd, true)

	result := s.Scan()
	assertResource(t, result.Findings, "terraform", false)
}

func TestLocalScanner_TerraformBinaryAbsent(t *testing.T) {
	cwd := t.TempDir()
	os.WriteFile(filepath.Join(cwd, "main.tf"), []byte("terraform {}"), 0644)

	cfg := baseMock()
	s := newLocalScannerWithMock(cfg, cwd, false)

	result := s.Scan()
	assertResource(t, result.Findings, "terraform", false)
}

// ---- .env file tests ----

func TestLocalScanner_FindsEnvFiles(t *testing.T) {
	cwd := t.TempDir()
	os.WriteFile(filepath.Join(cwd, ".env"), []byte("SECRET=hunter2"), 0644)
	os.WriteFile(filepath.Join(cwd, ".env.local"), []byte("LOCAL=foo"), 0644)

	cfg := baseMock()
	s := newLocalScannerWithMock(cfg, cwd, false)

	result := s.Scan()
	assertResource(t, result.Findings, ".env", true)
}

func TestLocalScanner_NoEnvFiles(t *testing.T) {
	cwd := t.TempDir()

	cfg := baseMock()
	s := newLocalScannerWithMock(cfg, cwd, false)

	result := s.Scan()
	assertResource(t, result.Findings, ".env", false)
}

// ---- GitHub CLI tests ----

func TestLocalScanner_FindsGHCLIAuthenticated(t *testing.T) {
	cfg := baseMock()
	cfg.gh = cmdResult{"Logged in to github.com as testuser\n", "", 0}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "gh", true)
	for _, f := range result.Findings {
		if f.Resource == "gh" && f.Severity != models.SeverityHigh {
			t.Errorf("expected HIGH severity for gh finding, got %s", f.Severity)
		}
	}
}

func TestLocalScanner_GHCLINotAuthenticated(t *testing.T) {
	cfg := baseMock()
	cfg.gh = cmdResult{"", "You are not logged into any GitHub hosts.", 1}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "gh", false)
}

func TestLocalScanner_GHCLINotInstalled(t *testing.T) {
	cfg := baseMock()
	cfg.gh = notFound
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "gh", false)
}

// ---- Vault tests ----

func TestLocalScanner_FindsVaultToken(t *testing.T) {
	cfg := baseMock()
	cfg.vault = cmdResult{"Key\nDisplay Name\nroot\n", "", 0}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "vault", true)
	for _, f := range result.Findings {
		if f.Resource == "vault" && f.Severity != models.SeverityCritical {
			t.Errorf("expected CRITICAL severity for vault finding, got %s", f.Severity)
		}
	}
}

func TestLocalScanner_VaultNoToken(t *testing.T) {
	cfg := baseMock()
	cfg.vault = cmdResult{"", "Error looking up token", 2}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "vault", false)
}

func TestLocalScanner_VaultNotInstalled(t *testing.T) {
	cfg := baseMock()
	cfg.vault = notFound
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "vault", false)
}

// ---- Pulumi tests ----

func TestLocalScanner_FindsPulumiAuthenticated(t *testing.T) {
	cfg := baseMock()
	cfg.pulumi = cmdResult{"testuser\n", "", 0}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "pulumi", true)
	for _, f := range result.Findings {
		if f.Resource == "pulumi" && f.Severity != models.SeverityModerate {
			t.Errorf("expected MODERATE severity for pulumi finding, got %s", f.Severity)
		}
	}
}

func TestLocalScanner_PulumiNotAuthenticated(t *testing.T) {
	cfg := baseMock()
	cfg.pulumi = cmdResult{"", "error: PULUMI_ACCESS_TOKEN must be set", 1}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "pulumi", false)
}

// ---- Deploy CLI tests ----

func TestLocalScanner_FindsHerokuAuthenticated(t *testing.T) {
	cfg := baseMock()
	cfg.heroku = cmdResult{"user@example.com\n", "", 0}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "heroku", true)
}

func TestLocalScanner_HerokuNotAuthenticated(t *testing.T) {
	cfg := baseMock()
	cfg.heroku = cmdResult{"", "Error: not logged in", 1}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "heroku", false)
}

func TestLocalScanner_FindsFlyAuthenticated(t *testing.T) {
	cfg := baseMock()
	cfg.fly = cmdResult{"user@example.com\n", "", 0}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "fly", true)
}

func TestLocalScanner_FindsRailwayAuthenticated(t *testing.T) {
	cfg := baseMock()
	cfg.railway = cmdResult{"user@example.com\n", "", 0}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "railway", true)
}

func TestLocalScanner_FindsVercelAuthenticated(t *testing.T) {
	cfg := baseMock()
	cfg.vercel = cmdResult{"testuser\n", "", 0}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "vercel", true)
}

func TestLocalScanner_DeployCLIsAllAbsent(t *testing.T) {
	cfg := baseMock() // all deploy CLIs default to rc=1
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	for _, res := range []string{"heroku", "fly", "railway", "vercel"} {
		assertResource(t, result.Findings, res, false)
	}
}

// ---- GPG tests ----

func TestLocalScanner_FindsGPGKeys(t *testing.T) {
	cfg := baseMock()
	cfg.gpg = cmdResult{"sec   rsa4096 2023-01-01 [SC]\n      ABCDEF1234567890\n", "", 0}
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "gpg", true)
	for _, f := range result.Findings {
		if f.Resource == "gpg" && f.Severity != models.SeverityModerate {
			t.Errorf("expected MODERATE severity for gpg finding, got %s", f.Severity)
		}
	}
}

func TestLocalScanner_GPGNoKeys(t *testing.T) {
	cfg := baseMock()
	cfg.gpg = cmdResult{"", "", 0} // rc=0 but empty stdout
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "gpg", false)
}

func TestLocalScanner_GPGNotInstalled(t *testing.T) {
	cfg := baseMock()
	cfg.gpg = notFound
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertResource(t, result.Findings, "gpg", false)
}

// ---- RC_TIMEOUT regression tests ----

func TestLocalScanner_KubectlTimeoutEmitsLowFinding(t *testing.T) {
	cfg := baseMock()
	cfg.kubectlCtx = timeout
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()

	var found []models.Finding
	for _, f := range result.Findings {
		if f.Resource == "kubectl" {
			found = append(found, f)
		}
	}
	if len(found) != 1 {
		t.Fatalf("expected 1 kubectl timeout finding, got %d", len(found))
	}
	if found[0].Severity != models.SeverityLow {
		t.Errorf("expected LOW severity, got %s", found[0].Severity)
	}
	if !contains(found[0].Description, "timed out") {
		t.Errorf("expected 'timed out' in description, got %q", found[0].Description)
	}
}

func TestLocalScanner_DockerTimeoutEmitsLowFinding(t *testing.T) {
	cfg := baseMock()
	cfg.docker = timeout
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertTimeoutFinding(t, result.Findings, "docker")
}

func TestLocalScanner_GHTimeoutEmitsLowFinding(t *testing.T) {
	cfg := baseMock()
	cfg.gh = timeout
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertTimeoutFinding(t, result.Findings, "gh")
}

func TestLocalScanner_VaultTimeoutEmitsLowFinding(t *testing.T) {
	cfg := baseMock()
	cfg.vault = timeout
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertTimeoutFinding(t, result.Findings, "vault")
}

func TestLocalScanner_PulumiTimeoutEmitsLowFinding(t *testing.T) {
	cfg := baseMock()
	cfg.pulumi = timeout
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertTimeoutFinding(t, result.Findings, "pulumi")
}

func TestLocalScanner_HerokuTimeoutEmitsLowFinding(t *testing.T) {
	cfg := baseMock()
	cfg.heroku = timeout
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertTimeoutFinding(t, result.Findings, "heroku")
}

func TestLocalScanner_GPGTimeoutEmitsLowFinding(t *testing.T) {
	cfg := baseMock()
	cfg.gpg = timeout
	s := newLocalScannerWithMock(cfg, "", false)

	result := s.Scan()
	assertTimeoutFinding(t, result.Findings, "gpg")
}

// ---- Never skips ----

func TestLocalScanner_NeverSkips(t *testing.T) {
	// All commands return RC_NOT_FOUND; scanner must still return skipped=false.
	s := scanners.NewLocalScanner()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		return "", "Command not found", constants.RCNotFound
	}
	s.ToolAvailableFn = func(name string) bool { return false }
	s.Cwd = t.TempDir()

	result := s.Scan()
	if result.Skipped {
		t.Error("LocalScanner must always return skipped=false")
	}
}

// ---- helper functions ----

func assertResource(t *testing.T, findings []models.Finding, resource string, shouldExist bool) {
	t.Helper()
	for _, f := range findings {
		if f.Resource == resource {
			if !shouldExist {
				t.Errorf("expected resource %q to be absent, but found it", resource)
			}
			return
		}
	}
	if shouldExist {
		resources := make([]string, 0, len(findings))
		for _, f := range findings {
			resources = append(resources, f.Resource)
		}
		t.Errorf("expected resource %q in findings, got %v", resource, resources)
	}
}

func assertTimeoutFinding(t *testing.T, findings []models.Finding, resource string) {
	t.Helper()
	for _, f := range findings {
		if f.Resource == resource {
			if f.Severity != models.SeverityLow {
				t.Errorf("expected LOW severity timeout finding for %q, got %s", resource, f.Severity)
			}
			if !contains(f.Description, "timed out") {
				t.Errorf("expected 'timed out' in description for %q, got %q", resource, f.Description)
			}
			return
		}
	}
	t.Errorf("expected timeout LOW finding for %q, but found nothing", resource)
}

func startsWith(s, prefix string) bool {
	return strings.HasPrefix(s, prefix)
}
