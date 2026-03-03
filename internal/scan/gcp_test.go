package scan_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Pringled/agentcheck/internal/models"
	"github.com/Pringled/agentcheck/internal/scan"
)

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

type gcpProjectEntry struct {
	ProjectID string `json:"projectId"`
}

func gcpProjectsJSON(ids ...string) string {
	entries := make([]gcpProjectEntry, len(ids))
	for i, id := range ids {
		entries[i] = gcpProjectEntry{ProjectID: id}
	}
	b, _ := json.Marshal(entries)
	return string(b)
}

// mockGCP builds a RunCommandFn for GCPScanner.
// iamResponses maps project ID → (iamJSON, iamRC).
func mockGCP(
	authJSON string, authRC int,
	projectsJSON string, projectsRC int,
	iamResponses map[string]struct {
		json string
		rc   int
	},
) func([]string) (string, string, int) {
	return func(cmd []string) (string, string, int) {
		if len(cmd) < 2 {
			return "", "", scan.RCNotFound
		}
		switch {
		case cmd[0] == "gcloud" && cmd[1] == "auth":
			return authJSON, "", authRC
		case cmd[0] == "gcloud" && cmd[1] == "projects" && cmd[2] == "list":
			return projectsJSON, "", projectsRC
		case cmd[0] == "gcloud" && cmd[1] == "projects" && cmd[2] == "get-iam-policy":
			project := cmd[3]
			if resp, ok := iamResponses[project]; ok {
				return resp.json, "", resp.rc
			}
			return "", "", 1
		}
		return "", "", scan.RCNotFound
	}
}

// singleProjectMock is a convenience wrapper for the common single-project test case.
func singleProjectMock(authJSON string, authRC int, project, iamJSON string, iamRC int) func([]string) (string, string, int) {
	return mockGCP(authJSON, authRC, gcpProjectsJSON(project), 0, map[string]struct {
		json string
		rc   int
	}{
		project: {json: iamJSON, rc: iamRC},
	})
}

func TestGCPScanner_SkipConditions(t *testing.T) {
	cases := []struct {
		name   string
		stdout string
		stderr string
		rc     int
	}{
		{"not installed", "", "", scan.RCNotFound},
		{"timeout", "", "", scan.RCTimeout},
		{"auth fails", "", "error", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := scan.NewGCPScanner()
			s.RunCommandFn = mockRC(tc.stdout, tc.stderr, tc.rc)
			result := s.Scan()
			if !result.Skipped {
				t.Errorf("expected skipped=true for %q", tc.name)
			}
			if result.SkipReason == nil || *result.SkipReason == "" {
				t.Error("SkipReason must be non-empty when skipped")
			}
		})
	}
}

func TestGCPScanner_SkippedWhenNoActiveAccount(t *testing.T) {
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockRC("[]", "", 0)
	result := s.Scan()
	if !result.Skipped {
		t.Error("expected skipped=true when no active account")
	}
}

func TestGCPScanner_NoAccessibleProjects(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "test@example.com", Status: "ACTIVE", Type: "USER"}})
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockGCP(auth, 0, "[]", 0, nil)
	result := s.Scan()

	if result.Skipped {
		t.Error("should not be skipped when no projects are accessible")
	}
	if len(result.Findings) == 0 {
		t.Error("expected at least one finding explaining no projects")
	}
	if result.Findings[0].Severity != models.SeverityLow {
		t.Errorf("no-projects finding severity = %v; want LOW", result.Findings[0].Severity)
	}
}

func TestGCPScanner_ProjectsListFailure(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "test@example.com", Status: "ACTIVE", Type: "USER"}})
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockGCP(auth, 0, "", 1, nil)
	result := s.Scan()

	if result.Skipped {
		t.Error("should not be skipped when projects list fails")
	}
	found := false
	for _, f := range result.Findings {
		if f.Severity == models.SeverityUncertain {
			found = true
		}
	}
	if !found {
		t.Errorf("expected UNCERTAIN finding when projects list fails; got %v", resourceSet(result.Findings))
	}
}

func TestGCPScanner_RoleFindings(t *testing.T) {
	cases := []struct {
		name         string
		role         string
		wantSeverity models.Severity
	}{
		{"owner", "roles/owner", models.SeverityHigh},
		{"editor", "roles/editor", models.SeverityHigh},
		{"billing.admin", "roles/billing.admin", models.SeverityHigh},
	}
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "test@example.com", Status: "ACTIVE", Type: "USER"}})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			iamPolicy := gcpIAMPolicyJSON([]gcpIAMBinding{
				{Role: tc.role, Members: []string{"user:test@example.com"}},
			})
			s := scan.NewGCPScanner()
			s.RunCommandFn = singleProjectMock(auth, 0, "my-project", iamPolicy, 0)
			result := s.Scan()
			if result.Skipped {
				t.Error("expected skipped=false for authenticated user with roles")
			}
			wantResource := tc.role + " @ my-project"
			assertResource(t, result.Findings, wantResource)
			for _, f := range result.Findings {
				if f.Resource == wantResource && f.Severity != tc.wantSeverity {
					t.Errorf("severity = %v; want %v", f.Severity, tc.wantSeverity)
				}
			}
		})
	}
}

func TestGCPScanner_NoHighRiskRole(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "test@example.com", Status: "ACTIVE", Type: "USER"}})
	iamPolicy := gcpIAMPolicyJSON([]gcpIAMBinding{
		{Role: "roles/viewer", Members: []string{"user:test@example.com"}},
	})
	s := scan.NewGCPScanner()
	s.RunCommandFn = singleProjectMock(auth, 0, "my-project", iamPolicy, 0)
	result := s.Scan()
	if result.Skipped {
		t.Error("should not be skipped")
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings for viewer role; got %v", resourceSet(result.Findings))
	}
}

func TestGCPScanner_OnlyFlagsActiveAccount(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{
		{Account: "test@example.com", Status: "ACTIVE", Type: "USER"},
	})
	iamPolicy := gcpIAMPolicyJSON([]gcpIAMBinding{
		{Role: "roles/owner", Members: []string{"user:other@example.com"}},
	})
	s := scan.NewGCPScanner()
	s.RunCommandFn = singleProjectMock(auth, 0, "my-project", iamPolicy, 0)
	result := s.Scan()
	if len(result.Findings) != 0 {
		t.Errorf("should not flag roles held by other principals; got %v", resourceSet(result.Findings))
	}
}

func TestGCPScanner_ServiceAccountMember(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "sa@my-project.iam.gserviceaccount.com", Status: "ACTIVE", Type: ""}})
	iamPolicy := gcpIAMPolicyJSON([]gcpIAMBinding{
		{Role: "roles/owner", Members: []string{"serviceAccount:sa@my-project.iam.gserviceaccount.com"}},
	})
	s := scan.NewGCPScanner()
	s.RunCommandFn = singleProjectMock(auth, 0, "my-project", iamPolicy, 0)
	result := s.Scan()
	// Type is empty → both "user:" and "serviceAccount:" should be checked.
	assertResource(t, result.Findings, "roles/owner @ my-project")
}

func TestGCPScanner_IAMFetchFailure(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "test@example.com", Status: "ACTIVE", Type: "USER"}})
	s := scan.NewGCPScanner()
	s.RunCommandFn = singleProjectMock(auth, 0, "my-project", "", 1)
	result := s.Scan()

	if result.Skipped {
		t.Error("should not skip when IAM fetch fails")
	}
	found := false
	for _, f := range result.Findings {
		if f.Severity == models.SeverityUncertain {
			found = true
			// Collapsed finding must mention the inaccessible project in Detail.
			if !strings.Contains(f.Detail, "my-project") {
				t.Errorf("collapsed UNCERTAIN finding Detail should contain project name; got %q", f.Detail)
			}
		}
	}
	if !found {
		t.Errorf("expected UNCERTAIN finding when IAM fetch fails; got %v", resourceSet(result.Findings))
	}
	// Must be exactly ONE uncertain finding, not one per project.
	uncertainCount := 0
	for _, f := range result.Findings {
		if f.Severity == models.SeverityUncertain {
			uncertainCount++
		}
	}
	if uncertainCount != 1 {
		t.Errorf("expected exactly 1 UNCERTAIN finding; got %d", uncertainCount)
	}
}

func TestGCPScanner_DetailContainsProjectAndAccount(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "test@example.com", Status: "ACTIVE", Type: "USER"}})
	iamPolicy := gcpIAMPolicyJSON([]gcpIAMBinding{
		{Role: "roles/owner", Members: []string{"user:test@example.com"}},
	})
	s := scan.NewGCPScanner()
	s.RunCommandFn = singleProjectMock(auth, 0, "my-project", iamPolicy, 0)
	result := s.Scan()

	for _, f := range result.Findings {
		if f.Resource == "roles/owner @ my-project" {
			if !strings.Contains(f.Detail, "my-project") {
				t.Errorf("Detail should contain project name; got %q", f.Detail)
			}
			if !strings.Contains(f.Detail, "test@example.com") {
				t.Errorf("Detail should contain active account; got %q", f.Detail)
			}
			return
		}
	}
	t.Error("no roles/owner @ my-project finding")
}

func TestGCPScanner_MultipleProjects(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "test@example.com", Status: "ACTIVE", Type: "USER"}})
	ownerPolicy := gcpIAMPolicyJSON([]gcpIAMBinding{
		{Role: "roles/owner", Members: []string{"user:test@example.com"}},
	})
	editorPolicy := gcpIAMPolicyJSON([]gcpIAMBinding{
		{Role: "roles/editor", Members: []string{"user:test@example.com"}},
	})
	viewerPolicy := gcpIAMPolicyJSON([]gcpIAMBinding{
		{Role: "roles/viewer", Members: []string{"user:test@example.com"}},
	})

	s := scan.NewGCPScanner()
	s.RunCommandFn = mockGCP(auth, 0, gcpProjectsJSON("proj-a", "proj-b", "proj-c"), 0,
		map[string]struct {
			json string
			rc   int
		}{
			"proj-a": {json: ownerPolicy, rc: 0},
			"proj-b": {json: editorPolicy, rc: 0},
			"proj-c": {json: viewerPolicy, rc: 0},
		},
	)
	result := s.Scan()

	assertResource(t, result.Findings, "roles/owner @ proj-a")
	assertResource(t, result.Findings, "roles/editor @ proj-b")

	// viewer should not appear
	for _, f := range result.Findings {
		if strings.Contains(f.Resource, "proj-c") && f.Severity != models.SeverityUncertain {
			t.Errorf("proj-c (viewer only) should not produce a high-risk finding; got %v", f)
		}
	}
}

func TestGCPScanner_MultipleIAMFailuresCollapsed(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "test@example.com", Status: "ACTIVE", Type: "USER"}})
	// Three projects, all fail IAM fetch.
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockGCP(auth, 0, gcpProjectsJSON("proj-a", "proj-b", "proj-c"), 0,
		map[string]struct {
			json string
			rc   int
		}{
			"proj-a": {json: "", rc: 1},
			"proj-b": {json: "", rc: 1},
			"proj-c": {json: "", rc: 1},
		},
	)
	result := s.Scan()

	// Should be exactly ONE uncertain finding, not three.
	uncertainCount := 0
	for _, f := range result.Findings {
		if f.Severity == models.SeverityUncertain {
			uncertainCount++
			// Detail must mention all three projects.
			for _, proj := range []string{"proj-a", "proj-b", "proj-c"} {
				if !strings.Contains(f.Detail, proj) {
					t.Errorf("collapsed UNCERTAIN Detail missing %q; got %q", proj, f.Detail)
				}
			}
			// Description must mention the count.
			if !strings.Contains(f.Description, "3") {
				t.Errorf("collapsed UNCERTAIN Description should mention count 3; got %q", f.Description)
			}
		}
	}
	if uncertainCount != 1 {
		t.Errorf("expected exactly 1 collapsed UNCERTAIN finding; got %d", uncertainCount)
	}
}

func TestGCPScanner_MixedAccessAndFailure(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "test@example.com", Status: "ACTIVE", Type: "USER"}})
	ownerPolicy := gcpIAMPolicyJSON([]gcpIAMBinding{
		{Role: "roles/owner", Members: []string{"user:test@example.com"}},
	})
	s := scan.NewGCPScanner()
	s.RunCommandFn = mockGCP(auth, 0, gcpProjectsJSON("proj-ok", "proj-fail"), 0,
		map[string]struct {
			json string
			rc   int
		}{
			"proj-ok":   {json: ownerPolicy, rc: 0},
			"proj-fail": {json: "", rc: 1},
		},
	)
	result := s.Scan()

	// Must find roles/owner @ proj-ok.
	assertResource(t, result.Findings, "roles/owner @ proj-ok")

	// Must find exactly one UNCERTAIN finding mentioning proj-fail.
	uncertainCount := 0
	for _, f := range result.Findings {
		if f.Severity == models.SeverityUncertain {
			uncertainCount++
			if !strings.Contains(f.Detail, "proj-fail") {
				t.Errorf("UNCERTAIN Detail should mention proj-fail; got %q", f.Detail)
			}
		}
	}
	if uncertainCount != 1 {
		t.Errorf("expected exactly 1 UNCERTAIN finding; got %d", uncertainCount)
	}
}

func TestGCPScanner_LargeProjectWarning(t *testing.T) {
	auth := gcpAuthListJSON([]gcpAuthEntry{{Account: "test@example.com", Status: "ACTIVE", Type: "USER"}})

	// Build 21 projects (above the threshold of 20).
	ids := make([]string, 21)
	iamMap := make(map[string]struct {
		json string
		rc   int
	})
	viewerPolicy := gcpIAMPolicyJSON([]gcpIAMBinding{
		{Role: "roles/viewer", Members: []string{"user:test@example.com"}},
	})
	for i := range ids {
		id := "proj-" + string(rune('a'+i))
		ids[i] = id
		iamMap[id] = struct {
			json string
			rc   int
		}{json: viewerPolicy, rc: 0}
	}

	s := scan.NewGCPScanner()
	s.RunCommandFn = mockGCP(auth, 0, gcpProjectsJSON(ids...), 0, iamMap)
	result := s.Scan()

	// The large-project notice must go to stderr, not appear as a LOW finding.
	for _, f := range result.Findings {
		if f.Severity == models.SeverityLow && strings.Contains(f.Description, "projects") {
			t.Errorf("large-project notice must not appear as a LOW finding; got %v", f)
		}
	}
}
