package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/Pringled/agentcheck/internal/models"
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

// gcpLargeProjectThreshold is the number of projects above which a warning is emitted.
const gcpLargeProjectThreshold = 20

// gcpAuthEntry is one entry from `gcloud auth list --format=json`.
type gcpAuthEntry struct {
	Account string `json:"account"`
	Status  string `json:"status"`
	Type    string `json:"type"` // "USER" or "SERVICE_ACCOUNT"; may be absent in CI
}

// gcpProject is one entry from `gcloud projects list --format=json`.
type gcpProject struct {
	ProjectID string `json:"projectId"`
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

// GCPScanner scans GCP IAM for active account and high-risk roles across all accessible projects.
// Uses gcloud CLI subprocess calls. Returns skipped=true if gcloud is not installed
// or no account is authenticated.
type GCPScanner struct {
	Base
	// RunCommandFn can be replaced in tests to mock subprocess calls.
	RunCommandFn func(cmd []string) (stdout, stderr string, rc int)
}

// NewGCPScanner creates a new GCPScanner with default settings.
func NewGCPScanner() *GCPScanner {
	s := &GCPScanner{Base: NewBase()}
	s.RunCommandFn = s.RunCommand
	return s
}

// Name returns the canonical scanner ID.
func (s *GCPScanner) Name() string { return "gcp" }

// Scan runs the GCP scan: auth check, project enumeration, and concurrent IAM policy analysis.
// Implements Scanner.
func (s *GCPScanner) Scan() models.ScanResult {
	// Step 1: Check installation and authentication
	stdout, _, rc := s.RunCommandFn([]string{"gcloud", "auth", "list", "--format=json"})
	if rc == RCNotFound {
		return skipped("gcp", "gcloud CLI not installed")
	}
	if rc == RCTimeout {
		return skipped("gcp", "gcloud: auth list timed out")
	}
	if rc != 0 {
		return skipped("gcp", "gcloud: auth list failed")
	}

	// Step 2: Parse authentication state. gcloud returns [] (exit 0) when not authenticated.
	var accounts []gcpAuthEntry
	if err := json.Unmarshal([]byte(stdout), &accounts); err != nil {
		return skipped("gcp", "gcloud: output parse error")
	}

	var active []gcpAuthEntry
	for _, a := range accounts {
		if a.Status == "ACTIVE" {
			active = append(active, a)
		}
	}
	if len(active) == 0 {
		return skipped("gcp", "gcloud: no active authenticated account")
	}

	// Use the first ACTIVE account. gcloud only permits one active account at a
	// time in practice; multiple ACTIVE entries can appear with service account
	// impersonation but are uncommon in developer shells. Scanning additional
	// active accounts is left as a future improvement.
	activeAccount := active[0].Account
	// Build candidate member strings. When the "type" field is absent (some CI
	// environments omit it) we check both prefixes to avoid false negatives.
	candidateMembers := buildCandidateMembers(activeAccount, active[0].Type)

	// Step 3: Enumerate all accessible projects.
	projects, err := s.listProjects()

	var findings []models.Finding

	// If project enumeration failed, fall back to active project only.
	if err != nil {
		findings = append(findings, models.Finding{
			Scanner:     "gcp",
			Resource:    activeAccount,
			Severity:    models.SeverityUncertain,
			Description: fmt.Sprintf("An AI agent running in this shell has an active GCP account (%s) but the project list could not be retrieved.", activeAccount),
			Detail:      err.Error(),
		})
		return models.ScanResult{ScannerName: "gcp", Findings: findings}
	}

	if len(projects) == 0 {
		// Authenticated but no projects accessible.
		findings = append(findings, models.Finding{
			Scanner:     "gcp",
			Resource:    activeAccount,
			Severity:    models.SeverityLow,
			Description: fmt.Sprintf("An AI agent running in this shell has an active GCP account (%s) but no accessible projects were found.", activeAccount),
		})
		return models.ScanResult{ScannerName: "gcp", Findings: findings}
	}

	// Warn via stderr if there are many projects — this is a UX notice, not a risk finding.
	if len(projects) > gcpLargeProjectThreshold {
		fmt.Fprintf(os.Stderr, "agentcheck: GCP account %s has access to %d projects; scanning all of them may take a moment\n", activeAccount, len(projects))
	}

	// Step 4: Check IAM policy for each project concurrently.
	findings = append(findings, s.scanAllProjects(projects, activeAccount, candidateMembers)...)
	return models.ScanResult{ScannerName: "gcp", Findings: findings}
}

// listProjects enumerates all GCP projects accessible to the active account.
// Returns the list of project IDs, or an error if enumeration fails.
func (s *GCPScanner) listProjects() ([]string, error) {
	stdout, _, rc := s.RunCommandFn([]string{"gcloud", "projects", "list", "--format=json"})
	if rc == RCTimeout {
		return nil, fmt.Errorf("gcloud: projects list timed out")
	}
	if rc != 0 {
		return nil, fmt.Errorf("gcloud: projects list failed (insufficient permissions?)")
	}
	var projects []gcpProject
	if err := json.Unmarshal([]byte(stdout), &projects); err != nil {
		return nil, fmt.Errorf("gcloud: projects list output parse error")
	}
	ids := make([]string, 0, len(projects))
	for _, p := range projects {
		if p.ProjectID != "" {
			ids = append(ids, p.ProjectID)
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// scanAllProjects checks IAM policy for each project concurrently and returns all findings.
// Projects whose IAM policy cannot be fetched are collected and collapsed into a single
// UNCERTAIN finding to avoid overwhelming output when many projects are inaccessible.
func (s *GCPScanner) scanAllProjects(projects []string, activeAccount string, candidateMembers map[string]bool) []models.Finding {
	type result struct {
		findings         []models.Finding
		inaccessibleProj string // non-empty when IAM fetch failed for this project
	}
	results := make([]result, len(projects))

	var wg sync.WaitGroup
	sem := make(chan struct{}, maxConcurrency)
	for i, project := range projects {
		wg.Add(1)
		go func(idx int, proj string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			findings, ok := s.scanProject(proj, activeAccount, candidateMembers)
			if !ok {
				results[idx].inaccessibleProj = proj
			} else {
				results[idx].findings = findings
			}
		}(i, project)
	}
	wg.Wait()

	// Flatten in stable order (results slice is already ordered by project name).
	var findings []models.Finding
	var inaccessible []string
	for _, r := range results {
		findings = append(findings, r.findings...)
		if r.inaccessibleProj != "" {
			inaccessible = append(inaccessible, r.inaccessibleProj)
		}
	}

	// Collapse all inaccessible projects into a single UNCERTAIN finding.
	if len(inaccessible) > 0 {
		sort.Strings(inaccessible)
		findings = append(findings, models.Finding{
			Scanner:  "gcp",
			Resource: activeAccount,
			Severity: models.SeverityUncertain,
			Description: fmt.Sprintf(
				"An AI agent running in this shell has an active GCP account (%s) with %d project(s) whose IAM policy could not be retrieved.",
				activeAccount, len(inaccessible)),
			Detail: fmt.Sprintf("Inaccessible projects: %s", strings.Join(inaccessible, ", ")),
		})
	}

	return findings
}

// scanProject fetches and analyses the IAM policy for a single project.
// Returns (findings, true) on success, or (nil, false) when the IAM fetch fails.
func (s *GCPScanner) scanProject(project, activeAccount string, candidateMembers map[string]bool) ([]models.Finding, bool) {
	iamStdout, _, iamRC := s.RunCommandFn([]string{"gcloud", "projects", "get-iam-policy", project, "--format=json"})
	if iamRC != 0 {
		return nil, false
	}

	var policy gcpIAMPolicy
	if err := json.Unmarshal([]byte(iamStdout), &policy); err != nil {
		return nil, false
	}

	return s.analyseIAMPolicy(policy, activeAccount, candidateMembers, project), true
}

// analyseIAMPolicy extracts high-risk-role findings for the active account from an IAM policy.
func (s *GCPScanner) analyseIAMPolicy(policy gcpIAMPolicy, activeAccount string, candidateMembers map[string]bool, project string) []models.Finding {
	var findings []models.Finding
	for _, binding := range policy.Bindings {
		role := binding.Role
		if !gcpHighRiskRoles[role] {
			continue
		}
		// Only flag if the active account is in this binding; this prevents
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
			Resource:    role + " @ " + project,
			Severity:    models.SeverityHigh,
			Description: fmt.Sprintf("An AI agent running in this shell can exercise %s on project %s.", role, project),
			Detail:      detail,
		})
	}
	return findings
}
