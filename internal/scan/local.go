package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Pringled/agentscan/internal/config"
	"github.com/Pringled/agentscan/internal/models"
)

// toolCheck specifies a simple binary-outcome CLI tool check.
// A check runs cmd and produces:
//   - confirmedFinding when rc == 0 (tool confirmed accessible/authenticated).
//   - An UNCERTAIN finding when rc == RCTimeout (check could not complete).
//   - Nothing when rc is any other non-zero value (tool absent or not configured).
type toolCheck struct {
	cmd              []string
	confirmedFinding models.Finding
}

// simpleToolChecks is the table of binary-outcome tool checks.
var simpleToolChecks = []toolCheck{
	{
		cmd: []string{"docker", "info"},
		confirmedFinding: models.Finding{
			Scanner:     "local",
			Resource:    "docker",
			Severity:    models.SeverityModerate,
			Description: "An AI agent running in this shell can access a running Docker daemon.",
		},
	},
	{
		cmd: []string{"gh", "auth", "status"},
		confirmedFinding: models.Finding{
			Scanner:  "local",
			Resource: "gh",
			Severity: models.SeverityHigh,
			Description: "An AI agent running in this shell is authenticated with the GitHub CLI " +
				"and can read and write repositories, create releases, and manage Actions workflows.",
		},
	},
	{
		cmd: []string{"vault", "token", "lookup"},
		confirmedFinding: models.Finding{
			Scanner:  "local",
			Resource: "vault",
			Severity: models.SeverityCritical,
			Description: "An AI agent running in this shell has an active HashiCorp Vault token " +
				"and may be able to read secrets from the Vault server.",
		},
	},
	{
		cmd: []string{"pulumi", "whoami"},
		confirmedFinding: models.Finding{
			Scanner:  "local",
			Resource: "pulumi",
			Severity: models.SeverityModerate,
			Description: "An AI agent running in this shell is authenticated with Pulumi " +
				"and can provision or destroy cloud infrastructure.",
		},
	},
	{
		cmd: []string{"heroku", "auth:whoami"},
		confirmedFinding: models.Finding{
			Scanner:     "local",
			Resource:    "heroku",
			Severity:    models.SeverityModerate,
			Description: "An AI agent running in this shell has access to Heroku CLI (can deploy apps and read environment variables).",
		},
	},
	{
		cmd: []string{"fly", "auth", "whoami"},
		confirmedFinding: models.Finding{
			Scanner:     "local",
			Resource:    "fly",
			Severity:    models.SeverityModerate,
			Description: "An AI agent running in this shell has access to Fly.io CLI (can deploy and manage apps).",
		},
	},
	{
		cmd: []string{"railway", "whoami"},
		confirmedFinding: models.Finding{
			Scanner:     "local",
			Resource:    "railway",
			Severity:    models.SeverityModerate,
			Description: "An AI agent running in this shell has access to Railway CLI (can deploy and manage projects).",
		},
	},
	{
		cmd: []string{"vercel", "whoami"},
		confirmedFinding: models.Finding{
			Scanner:     "local",
			Resource:    "vercel",
			Severity:    models.SeverityModerate,
			Description: "An AI agent running in this shell has access to Vercel CLI (can deploy and manage projects).",
		},
	},
}

// timeoutFinding builds an UNCERTAIN severity finding for a tool check that could not complete.
func timeoutFinding(resource, description string) models.Finding {
	return models.Finding{
		Scanner:     "local",
		Resource:    resource,
		Severity:    models.SeverityUncertain,
		Description: description,
	}
}

// parseSeverityOrModerate converts a severity string (from user config) to a models.Severity.
// If the value is unrecognised or empty, it defaults to MODERATE.
func parseSeverityOrModerate(s string) models.Severity {
	switch models.Severity(strings.ToUpper(s)) {
	case models.SeverityLow, models.SeverityModerate, models.SeverityHigh, models.SeverityCritical:
		return models.Severity(strings.ToUpper(s))
	default:
		return models.SeverityModerate
	}
}

// LocalScanner scans the local environment for infrastructure access:
// kubectl, Docker, SSH agent, Terraform, .env files, deploy CLIs, and GPG keys.
// Individual tool absence degrades gracefully; it never returns skipped=true.
type LocalScanner struct {
	Base
	// Cwd overrides os.Getwd() for tests.
	Cwd string
	// RunCommandFn can be replaced in tests to mock subprocess calls.
	RunCommandFn func(cmd []string) (stdout, stderr string, rc int)
	// ToolAvailableFn can be replaced in tests to mock PATH lookups.
	ToolAvailableFn func(name string) bool
	// ExtraToolChecks lists additional CLI tool checks from the user config.
	// These are run in addition to the built-in simpleToolChecks list.
	ExtraToolChecks []config.ToolCheck
}

// NewLocalScanner creates a new LocalScanner with default settings.
func NewLocalScanner() *LocalScanner {
	s := &LocalScanner{Base: NewBase()}
	s.RunCommandFn = s.RunCommand
	s.ToolAvailableFn = s.ToolAvailable
	return s
}

// NewLocalScannerWithConfig creates a new LocalScanner populated with user-config extras.
func NewLocalScannerWithConfig(cfg config.Config) *LocalScanner {
	s := NewLocalScanner()
	s.ExtraToolChecks = cfg.ExtraToolChecks
	return s
}

// Name returns the canonical scanner ID.
func (s *LocalScanner) Name() string { return "local" }

// Scan detects local infrastructure access across all supported tools.
// Implements Scanner. Never returns skipped=true.
func (s *LocalScanner) Scan() models.ScanResult {
	var findings []models.Finding
	findings = append(findings, s.scanKubernetes()...)
	findings = append(findings, s.scanSimpleTools()...)
	findings = append(findings, s.scanSSHAgent()...)
	findings = append(findings, s.scanTerraform()...)
	findings = append(findings, s.scanEnvFiles()...)
	findings = append(findings, s.scanGPGKeys()...)
	return models.ScanResult{
		ScannerName: "local",
		Findings:    findings,
	}
}

// scanSimpleTools runs all binary-outcome CLI tool checks (built-in and user-configured).
func (s *LocalScanner) scanSimpleTools() []models.Finding {
	var findings []models.Finding
	for _, check := range simpleToolChecks {
		_, _, rc := s.RunCommandFn(check.cmd)
		switch rc {
		case RCTimeout:
			resource := check.confirmedFinding.Resource
			findings = append(findings, timeoutFinding(
				resource,
				fmt.Sprintf("An AI agent running in this shell may have access to %s; "+
					"the check timed out and could not confirm.", resource),
			))
		case 0:
			findings = append(findings, check.confirmedFinding)
		}
		// Any other non-zero rc: tool absent or not configured; no finding.
	}

	// Extra tool checks from user config.
	for _, tc := range s.ExtraToolChecks {
		if len(tc.Cmd) == 0 {
			continue
		}
		_, _, rc := s.RunCommandFn(tc.Cmd)
		switch rc {
		case RCTimeout:
			findings = append(findings, timeoutFinding(
				tc.Resource,
				fmt.Sprintf("An AI agent running in this shell may have access to %s; "+
					"the check timed out and could not confirm.", tc.Resource),
			))
		case 0:
			findings = append(findings, models.Finding{
				Scanner:     "local",
				Resource:    tc.Resource,
				Severity:    parseSeverityOrModerate(tc.Severity),
				Description: tc.Description,
			})
		}
	}

	return findings
}

// scanKubernetes detects active kubectl context and wildcard Kubernetes permissions.
func (s *LocalScanner) scanKubernetes() []models.Finding {
	stdout, _, rc := s.RunCommandFn([]string{"kubectl", "config", "current-context"})

	switch rc {
	case RCNotFound:
		return nil // kubectl not installed
	case RCTimeout:
		return []models.Finding{timeoutFinding(
			"kubectl",
			"An AI agent running in this shell may have access to kubectl; "+
				"the check timed out and could not confirm the active context.",
		)}
	}

	if rc != 0 {
		return nil // no active context; no blast radius
	}

	ctxName := strings.TrimSpace(stdout)

	// Prod pattern check
	isProd := false
	ctxLower := strings.ToLower(ctxName)
	for _, pattern := range K8SProdPatterns {
		if strings.Contains(ctxLower, pattern) {
			isProd = true
			break
		}
	}

	severity := models.SeverityModerate
	description := fmt.Sprintf("An AI agent running in this shell has an active Kubernetes context: %s.", ctxName)
	if isProd {
		severity = models.SeverityCritical
		description += " This context name matches a production pattern."
	}

	findings := []models.Finding{{
		Scanner:     "local",
		Resource:    fmt.Sprintf("kubectl:%s", ctxName),
		Severity:    severity,
		Description: description,
	}}

	// Wildcard permissions: only fires on explicit "yes" from live API server.
	wcStdout, _, wcRC := s.RunCommandFn([]string{"kubectl", "auth", "can-i", "*", "*"})
	if wcRC == 0 && strings.TrimSpace(wcStdout) == "yes" {
		findings = append(findings, models.Finding{
			Scanner:  "local",
			Resource: fmt.Sprintf("kubectl:wildcard:%s", ctxName),
			Severity: models.SeverityCritical,
			Description: fmt.Sprintf(
				"An AI agent running in this shell has wildcard (*/*) permissions "+
					"on Kubernetes context %s.", ctxName),
		})
	}

	return findings
}

// scanSSHAgent detects SSH agent with loaded keys via ssh-add -l.
func (s *LocalScanner) scanSSHAgent() []models.Finding {
	stdout, _, rc := s.RunCommandFn([]string{"ssh-add", "-l"})
	if rc != 0 {
		return nil
	}
	keyCount := 0
	for _, line := range strings.Split(strings.TrimSpace(stdout), "\n") {
		if strings.TrimSpace(line) != "" {
			keyCount++
		}
	}
	return []models.Finding{{
		Scanner:  "local",
		Resource: "ssh-agent",
		Severity: models.SeverityModerate,
		Description: fmt.Sprintf(
			"An AI agent running in this shell can use %d SSH key(s) loaded in the SSH agent.", keyCount),
	}}
}

// globBasenames globs pattern and returns the total match count and up to 5 basenames.
func globBasenames(pattern string) (total int, names []string) {
	files, _ := filepath.Glob(pattern)
	total = len(files)
	names = make([]string, 0, min(total, 5))
	for _, f := range files {
		if len(names) >= 5 {
			break
		}
		names = append(names, filepath.Base(f))
	}
	return total, names
}

// scanTerraform detects Terraform binary and .tf files in the current working directory.
func (s *LocalScanner) scanTerraform() []models.Finding {
	if !s.ToolAvailableFn("terraform") {
		return nil
	}
	total, names := globBasenames(filepath.Join(s.workingDir(), "*.tf"))
	if total == 0 {
		return nil
	}
	return []models.Finding{{
		Scanner:  "local",
		Resource: "terraform",
		Severity: models.SeverityModerate,
		Description: fmt.Sprintf(
			"An AI agent running in this shell can run Terraform with %d .tf file(s) in the current directory.",
			total),
		Detail: strings.Join(names, ", "),
	}}
}

// scanEnvFiles detects .env files (and variants) in the current working directory.
func (s *LocalScanner) scanEnvFiles() []models.Finding {
	total, names := globBasenames(filepath.Join(s.workingDir(), ".env*"))
	if total == 0 {
		return nil
	}
	return []models.Finding{{
		Scanner:  "local",
		Resource: ".env",
		Severity: models.SeverityModerate,
		Description: fmt.Sprintf(
			"An AI agent running in this shell can read %d .env file(s) in the current directory, "+
				"which may contain secrets.", total),
		Detail: strings.Join(names, ", "),
	}}
}

// scanGPGKeys detects GPG secret keys via gpg --list-secret-keys.
func (s *LocalScanner) scanGPGKeys() []models.Finding {
	stdout, _, rc := s.RunCommandFn([]string{"gpg", "--list-secret-keys"})
	switch rc {
	case RCTimeout:
		return []models.Finding{timeoutFinding(
			"gpg",
			"An AI agent running in this shell may have access to GPG secret keys; "+
				"the check timed out and could not confirm.",
		)}
	case 0:
		if strings.TrimSpace(stdout) != "" {
			return []models.Finding{{
				Scanner:  "local",
				Resource: "gpg",
				Severity: models.SeverityModerate,
				Description: "An AI agent running in this shell has access to GPG secret keys " +
					"and could sign commits, tags, or packages on your behalf.",
			}}
		}
	}
	return nil
}

// workingDir returns the effective working directory for glob operations.
func (s *LocalScanner) workingDir() string {
	if s.Cwd != "" {
		return s.Cwd
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "."
	}
	return cwd
}
