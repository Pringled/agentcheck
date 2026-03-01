package scan_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Pringled/agentscan/internal/models"
	"github.com/Pringled/agentscan/internal/scan"
)

// ---------------------------------------------------------------------------
// GCPScanner test helpers
// ---------------------------------------------------------------------------

type gcpAuthEntry struct {
	Account string `json:"account"`
	Status  string `json:"status"`
	Type    string `json:"type,omitempty"`
}

func gcpAuthListJSON(entries []gcpAuthEntry) string {
	b, _ := json.Marshal(entries)
	return string(b)
}

type gcpIAMBinding struct {
	Role    string   `json:"role"`
	Members []string `json:"members"`
}

type gcpIAMPolicy struct {
	Bindings []gcpIAMBinding `json:"bindings"`
}

func gcpIAMPolicyJSON(bindings []gcpIAMBinding) string {
	b, _ := json.Marshal(gcpIAMPolicy{Bindings: bindings})
	return string(b)
}

// mockGCP builds a RunCommandFn for GCPScanner.
func mockGCP(
	authJSON string, authRC int,
	project string, projectRC int,
	iamJSON string, iamRC int,
) func([]string) (string, string, int) {
	return func(cmd []string) (string, string, int) {
		if len(cmd) < 2 {
			return "", "", scan.RCNotFound
		}
		switch {
		case cmd[0] == "gcloud" && cmd[1] == "auth":
			return authJSON, "", authRC
		case cmd[0] == "gcloud" && cmd[1] == "config":
			return project, "", projectRC
		case cmd[0] == "gcloud" && cmd[1] == "projects":
			return iamJSON, "", iamRC
		}
		return "", "", scan.RCNotFound
	}
}

// ---------------------------------------------------------------------------
// GCPScanner — skip conditions
// ---------------------------------------------------------------------------

func TestGCPScanner_SkippedWhenNotInstalled(t *testing.T) {
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockRC("", "", scan.RCNotFound)
	result := s.Scan()
	if !result.Skipped {
		t.Error("expected skipped=true when gcloud not installed")
	}
	if result.SkipReason == nil || *result.SkipReason == "" {
		t.Error("SkipReason must be set when gcloud not installed")
	}
}

func TestGCPScanner_SkippedOnTimeout(t *testing.T) {
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockRC("", "", scan.RCTimeout)
	result := s.Scan()
	if !result.Skipped {
		t.Error("expected skipped=true on timeout")
	}
}

func TestGCPScanner_SkippedWhenAuthFails(t *testing.T) {
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockRC("", "error", 1)
	result := s.Scan()
	if !result.Skipped {
		t.Error("expected skipped=true when gcloud auth list fails")
	}
}

func TestGCPScanner_SkippedWhenNoActiveAccount(t *testing.T) {
	// gcloud auth list returns empty list — no active accounts
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockGCP("[]", 0, "", scan.RCNotFound, "", scan.RCNotFound)
	result := s.Scan()
	if !result.Skipped {
		t.Error("expected skipped=true when no active account")
	}
}

// ---------------------------------------------------------------------------
// GCPScanner — no default project
// ---------------------------------------------------------------------------

func TestGCPScanner_NoDefaultProject(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "test@example.com", Status: "ACTIVE", Type: "USER"}})
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockGCP(auth, 0, "(unset)", 0, "", scan.RCNotFound)
	result := s.Scan()

	if result.Skipped {
		t.Error("should not be skipped when no project is set")
	}
	assertResource(t, result.Findings, "test@example.com")
	for _, f := range result.Findings {
		if f.Resource == "test@example.com" && f.Severity != models.SeverityLow {
			t.Errorf("no-project finding severity = %v; want LOW", f.Severity)
		}
	}
}

// ---------------------------------------------------------------------------
// GCPScanner — IAM policy analysis
// ---------------------------------------------------------------------------

func TestGCPScanner_OwnerRole(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "test@example.com", Status: "ACTIVE", Type: "USER"}})
	iamPolicy := gcpIAMPolicyJSON([]gcpIAMBinding{
		{Role: "roles/owner", Members: []string{"user:test@example.com"}},
	})
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockGCP(auth, 0, "my-project", 0, iamPolicy, 0)
	result := s.Scan()

	if result.Skipped {
		t.Error("expected skipped=false for authenticated user with roles")
	}
	assertResource(t, result.Findings, "roles/owner")
	for _, f := range result.Findings {
		if f.Resource == "roles/owner" && f.Severity != models.SeverityHigh {
			t.Errorf("roles/owner severity = %v; want HIGH", f.Severity)
		}
	}
}

func TestGCPScanner_EditorRole(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "test@example.com", Status: "ACTIVE", Type: "USER"}})
	iamPolicy := gcpIAMPolicyJSON([]gcpIAMBinding{
		{Role: "roles/editor", Members: []string{"user:test@example.com"}},
	})
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockGCP(auth, 0, "my-project", 0, iamPolicy, 0)
	result := s.Scan()
	assertResource(t, result.Findings, "roles/editor")
}

func TestGCPScanner_BillingAdmin(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "test@example.com", Status: "ACTIVE", Type: "USER"}})
	iamPolicy := gcpIAMPolicyJSON([]gcpIAMBinding{
		{Role: "roles/billing.admin", Members: []string{"user:test@example.com"}},
	})
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockGCP(auth, 0, "my-project", 0, iamPolicy, 0)
	result := s.Scan()
	assertResource(t, result.Findings, "roles/billing.admin")
}

func TestGCPScanner_NoHighRiskRole(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "test@example.com", Status: "ACTIVE", Type: "USER"}})
	iamPolicy := gcpIAMPolicyJSON([]gcpIAMBinding{
		{Role: "roles/viewer", Members: []string{"user:test@example.com"}},
	})
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockGCP(auth, 0, "my-project", 0, iamPolicy, 0)
	result := s.Scan()
	if result.Skipped {
		t.Error("should not be skipped")
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings for viewer role; got %v", resourceSet(result.Findings))
	}
}

func TestGCPScanner_OnlyFlagsActiveAccount(t *testing.T) {
	// "other@example.com" has Owner but only "test@example.com" is active.
	auth := gcpAuthListJSON([]gcpAuthEntry{
		{Account: "test@example.com", Status: "ACTIVE", Type: "USER"},
	})
	iamPolicy := gcpIAMPolicyJSON([]gcpIAMBinding{
		{Role: "roles/owner", Members: []string{"user:other@example.com"}},
	})
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockGCP(auth, 0, "my-project", 0, iamPolicy, 0)
	result := s.Scan()

	if len(result.Findings) != 0 {
		t.Errorf("should not flag roles held by other principals; got %v", resourceSet(result.Findings))
	}
}

// ---------------------------------------------------------------------------
// GCPScanner — service account type
// ---------------------------------------------------------------------------

func TestGCPScanner_ServiceAccountMember(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "sa@my-project.iam.gserviceaccount.com", Status: "ACTIVE", Type: ""}})
	iamPolicy := gcpIAMPolicyJSON([]gcpIAMBinding{
		{Role: "roles/owner", Members: []string{"serviceAccount:sa@my-project.iam.gserviceaccount.com"}},
	})
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockGCP(auth, 0, "my-project", 0, iamPolicy, 0)
	result := s.Scan()
	// Type is empty → both "user:" and "serviceAccount:" should be checked.
	assertResource(t, result.Findings, "roles/owner")
}

// ---------------------------------------------------------------------------
// GCPScanner — IAM fetch failure
// ---------------------------------------------------------------------------

func TestGCPScanner_IAMFetchFailure(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "test@example.com", Status: "ACTIVE", Type: "USER"}})
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockGCP(auth, 0, "my-project", 0, "", 1) // IAM call fails
	result := s.Scan()

	if result.Skipped {
		t.Error("should not skip when IAM fetch fails")
	}
	found := false
	for _, f := range result.Findings {
		if f.Severity == models.SeverityUncertain {
			found = true
		}
	}
	if !found {
		t.Errorf("expected UNCERTAIN finding when IAM fetch fails; got %v", resourceSet(result.Findings))
	}
}

// ---------------------------------------------------------------------------
// GCPScanner — detail format
// ---------------------------------------------------------------------------

func TestGCPScanner_DetailContainsProjectAndAccount(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "test@example.com", Status: "ACTIVE", Type: "USER"}})
	iamPolicy := gcpIAMPolicyJSON([]gcpIAMBinding{
		{Role: "roles/owner", Members: []string{"user:test@example.com"}},
	})
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockGCP(auth, 0, "my-project", 0, iamPolicy, 0)
	result := s.Scan()

	for _, f := range result.Findings {
		if f.Resource == "roles/owner" {
			if !strings.Contains(f.Detail, "my-project") {
				t.Errorf("Detail should contain project name; got %q", f.Detail)
			}
			if !strings.Contains(f.Detail, "test@example.com") {
				t.Errorf("Detail should contain active account; got %q", f.Detail)
			}
			return
		}
	}
	t.Error("no roles/owner finding")
}
