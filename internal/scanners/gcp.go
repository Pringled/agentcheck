package scanners

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Pringled/agentguard-go/internal/constants"
	"github.com/Pringled/agentguard-go/internal/models"
	"github.com/Pringled/agentguard-go/internal/scanner"
)

// gcpHighRiskRoles is the set of GCP IAM role names that represent high-risk access.
var gcpHighRiskRoles = map[string]bool{
	"roles/owner":                          true,
	"roles/editor":                         true,
	"roles/billing.admin":                  true,
	"roles/compute.admin":                  true,
	"roles/bigquery.admin":                 true,
	"roles/iam.serviceAccountAdmin":        true,
	"roles/resourcemanager.projectCreator": true,
}

// gcpAuthEntry is one entry from `gcloud auth list --format=json`.
type gcpAuthEntry struct {
	Account string `json:"account"`
	Status  string `json:"status"`
	Type    string `json:"type"` // "USER" or "SERVICE_ACCOUNT"; may be absent in CI
}

// gcpIAMPolicy is the parsed shape of `gcloud projects get-iam-policy --format=json`.
type gcpIAMPolicy struct {
	Bindings []struct {
		Role    string   `json:"role"`
		Members []string `json:"members"`
	} `json:"bindings"`
}

// buildCandidateMembers derives the IAM member strings to match against policy bindings.
//
// When rawType is empty (field absent in some CI environments), both
// "user:<account>" and "serviceAccount:<account>" are returned so the caller
// can check either binding without producing false negatives.
func buildCandidateMembers(account, rawType string) map[string]bool {
	if rawType == "" {
		return map[string]bool{
			"user:" + account:           true,
			"serviceAccount:" + account: true,
		}
	}
	if rawType == "USER" {
		return map[string]bool{"user:" + account: true}
	}
	return map[string]bool{"serviceAccount:" + account: true}
}

// GCPScanner scans GCP IAM for active account, active project, and high-risk roles.
// Uses gcloud CLI subprocess calls. Returns skipped=true if gcloud is not installed
// or no account is authenticated.
type GCPScanner struct {
	scanner.Base
	// RunCommandFn can be replaced in tests to mock subprocess calls.
	RunCommandFn func(cmd []string) (stdout, stderr string, rc int)
}

// NewGCPScanner creates a new GCPScanner with default settings.
func NewGCPScanner() *GCPScanner {
	s := &GCPScanner{Base: scanner.NewBase()}
	s.RunCommandFn = s.Base.RunCommand
	return s
}

// Scan runs the GCP scan: auth check, project detection, and IAM policy analysis.
// Implements scanner.Scanner.
func (s *GCPScanner) Scan() models.ScanResult {
	// Step 1: Check installation and authentication
	stdout, _, rc := s.RunCommandFn([]string{"gcloud", "auth", "list", "--format=json"})
	if rc == constants.RCNotFound {
		return models.ScanResult{ScannerName: "gcp", Skipped: true, SkipReason: strPtr("gcloud CLI not installed")}
	}
	if rc == constants.RCTimeout {
		return models.ScanResult{ScannerName: "gcp", Skipped: true, SkipReason: strPtr("gcloud: auth list timed out")}
	}
	if rc != 0 {
		return models.ScanResult{ScannerName: "gcp", Skipped: true, SkipReason: strPtr("gcloud: auth list failed")}
	}

	// Step 2: Parse authentication state — gcloud returns [] (exit 0) when not authenticated
	var accounts []gcpAuthEntry
	if err := json.Unmarshal([]byte(stdout), &accounts); err != nil {
		return models.ScanResult{ScannerName: "gcp", Skipped: true, SkipReason: strPtr("gcloud: output parse error")}
	}

	var active []gcpAuthEntry
	for _, a := range accounts {
		if a.Status == "ACTIVE" {
			active = append(active, a)
		}
	}
	if len(active) == 0 {
		return models.ScanResult{ScannerName: "gcp", Skipped: true, SkipReason: strPtr("gcloud: no active authenticated account")}
	}

	activeAccount := active[0].Account
	// Build candidate member strings. When the "type" field is absent (some CI
	// environments omit it) we check both prefixes to avoid false negatives.
	candidateMembers := buildCandidateMembers(activeAccount, active[0].Type)

	var findings []models.Finding

	// Step 3: Get active project (plain text output, not JSON)
	projStdout, _, projRC := s.RunCommandFn([]string{"gcloud", "config", "get-value", "project"})
	project := strings.TrimSpace(projStdout)
	if projRC != 0 || project == "" || project == "(unset)" {
		findings = append(findings, models.Finding{
			Scanner:  "gcp",
			Resource: activeAccount,
			Severity: models.SeverityLow,
			Description: fmt.Sprintf(
				"An AI agent running in this shell has an active GCP account (%s) "+
					"but no default project is set.",
				activeAccount),
		})
		return models.ScanResult{ScannerName: "gcp", Findings: findings}
	}

	// Step 4: Fetch and analyse IAM policy
	iamStdout, _, iamRC := s.RunCommandFn([]string{"gcloud", "projects", "get-iam-policy", project, "--format=json"})
	if iamRC != 0 {
		detail := "Could not retrieve IAM policy — insufficient permissions or project does not exist."
		findings = append(findings, models.Finding{
			Scanner:  "gcp",
			Resource: activeAccount + " @ " + project,
			Severity: models.SeverityLow,
			Description: fmt.Sprintf(
				"An AI agent running in this shell has an active GCP account (%s) on project %s.",
				activeAccount, project),
			Detail: &detail,
		})
		return models.ScanResult{ScannerName: "gcp", Findings: findings}
	}

	var policy gcpIAMPolicy
	if err := json.Unmarshal([]byte(iamStdout), &policy); err != nil {
		return models.ScanResult{ScannerName: "gcp", Findings: findings}
	}

	findings = append(findings, s.analyseIAMPolicy(policy, activeAccount, candidateMembers, project)...)
	return models.ScanResult{ScannerName: "gcp", Findings: findings}
}

// analyseIAMPolicy extracts high-risk-role findings for the active account from an IAM policy.
func (s *GCPScanner) analyseIAMPolicy(policy gcpIAMPolicy, activeAccount string, candidateMembers map[string]bool, project string) []models.Finding {
	var findings []models.Finding
	for _, binding := range policy.Bindings {
		role := binding.Role
		if !gcpHighRiskRoles[role] {
			continue
		}
		// Only flag if the active account is in this binding — prevents
		// false positives when other principals hold high-risk roles.
		matched := false
		for _, member := range binding.Members {
			if candidateMembers[member] {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		detail := fmt.Sprintf("Project: %s | Active account: %s", project, activeAccount)
		findings = append(findings, models.Finding{
			Scanner:     "gcp",
			Resource:    role,
			Severity:    models.SeverityHigh,
			Description: fmt.Sprintf("An AI agent running in this shell can exercise %s on project %s.", role, project),
			Detail:      &detail,
		})
	}
	return findings
}
