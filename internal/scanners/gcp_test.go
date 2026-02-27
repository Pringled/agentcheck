package scanners_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Pringled/agentguard-go/internal/constants"
	"github.com/Pringled/agentguard-go/internal/models"
	"github.com/Pringled/agentguard-go/internal/scanners"
)

// --- helpers ---

func gcpAuthJSON(account, accountType string) string {
	entry := map[string]string{"account": account, "status": "ACTIVE"}
	if accountType != "" {
		entry["type"] = accountType
	}
	b, _ := json.Marshal([]interface{}{entry})
	return string(b)
}

func gcpIAMJSON(roles []string, account, prefix string) string {
	type binding struct {
		Role    string   `json:"role"`
		Members []string `json:"members"`
	}
	bindings := make([]binding, len(roles))
	for i, role := range roles {
		bindings[i] = binding{
			Role:    role,
			Members: []string{prefix + ":" + account},
		}
	}
	b, _ := json.Marshal(map[string]interface{}{
		"bindings": bindings,
		"etag":     "abc",
		"version":  1,
	})
	return string(b)
}

func newMockGCP() *scanners.GCPScanner {
	return &scanners.GCPScanner{}
}

// makeMockGCPRun builds a RunCommandFn that routes auth/project/iam calls.
func makeMockGCPRun(authJSON, projectOut, iamJSON string) func([]string) (string, string, int) {
	return func(cmd []string) (string, string, int) {
		if sliceContainsStr(cmd, "auth") && sliceContainsStr(cmd, "list") {
			return authJSON, "", 0
		}
		if sliceContainsStr(cmd, "get-value") {
			return projectOut, "", 0
		}
		if sliceContainsStr(cmd, "get-iam-policy") {
			return iamJSON, "", 0
		}
		return "", "unexpected", 1
	}
}

// --- skip tests ---

func TestGCPScanner_SkipsWhenNotInstalled(t *testing.T) {
	s := newMockGCP()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		return "", "Command not found: gcloud", constants.RCNotFound
	}
	result := s.Scan()
	if !result.Skipped {
		t.Fatal("expected skipped=true")
	}
	if result.SkipReason == nil || !strings.Contains(*result.SkipReason, "not installed") {
		t.Errorf("skip reason should mention 'not installed', got: %v", result.SkipReason)
	}
}

func TestGCPScanner_SkipsWhenAuthListTimesOut(t *testing.T) {
	s := newMockGCP()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		return "", "timed out", constants.RCTimeout
	}
	result := s.Scan()
	if !result.Skipped {
		t.Fatal("expected skipped=true")
	}
	if result.SkipReason == nil || !strings.Contains(*result.SkipReason, "timed out") {
		t.Errorf("skip reason should mention 'timed out', got: %v", result.SkipReason)
	}
}

func TestGCPScanner_SkipsWhenNotAuthenticated(t *testing.T) {
	s := newMockGCP()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		return "[]", "", 0
	}
	result := s.Scan()
	if !result.Skipped {
		t.Fatal("expected skipped=true when auth list returns empty")
	}
}

// --- happy path ---

func TestGCPScanner_EmptyWhenNoHighRiskRoles(t *testing.T) {
	s := newMockGCP()
	s.RunCommandFn = makeMockGCPRun(
		gcpAuthJSON("admin@example.com", "USER"),
		"my-project",
		gcpIAMJSON([]string{"roles/viewer", "roles/logging.viewer"}, "admin@example.com", "user"),
	)
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(result.Findings))
	}
}

func TestGCPScanner_FindsOwnerRole(t *testing.T) {
	s := newMockGCP()
	s.RunCommandFn = makeMockGCPRun(
		gcpAuthJSON("admin@example.com", "USER"),
		"my-project",
		gcpIAMJSON([]string{"roles/owner"}, "admin@example.com", "user"),
	)
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result.Findings))
	}
	if result.Findings[0].Severity != models.SeverityHigh {
		t.Errorf("expected HIGH severity, got %s", result.Findings[0].Severity)
	}
	if result.Findings[0].Resource != "roles/owner" {
		t.Errorf("expected resource=roles/owner, got %s", result.Findings[0].Resource)
	}
}

func TestGCPScanner_FindsMultipleHighRiskRoles(t *testing.T) {
	s := newMockGCP()
	s.RunCommandFn = makeMockGCPRun(
		gcpAuthJSON("admin@example.com", "USER"),
		"my-project",
		gcpIAMJSON([]string{"roles/owner", "roles/editor"}, "admin@example.com", "user"),
	)
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	if len(result.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(result.Findings))
	}
	resources := map[string]bool{}
	for _, f := range result.Findings {
		resources[f.Resource] = true
	}
	if !resources["roles/owner"] || !resources["roles/editor"] {
		t.Error("expected findings for roles/owner and roles/editor")
	}
}

func TestGCPScanner_IgnoresCustomProjectRoles(t *testing.T) {
	s := newMockGCP()
	s.RunCommandFn = makeMockGCPRun(
		gcpAuthJSON("admin@example.com", "USER"),
		"my-project",
		gcpIAMJSON([]string{"projects/my-project/roles/CustomAdminRole"}, "admin@example.com", "user"),
	)
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings for custom role, got %d", len(result.Findings))
	}
}

func TestGCPScanner_LowFindingWhenNoProjectSet(t *testing.T) {
	s := newMockGCP()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if sliceContainsStr(cmd, "auth") && sliceContainsStr(cmd, "list") {
			return gcpAuthJSON("admin@example.com", "USER"), "", 0
		}
		if sliceContainsStr(cmd, "get-value") {
			return "(unset)", "", 0
		}
		return "", "unexpected", 1
	}
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result.Findings))
	}
	if result.Findings[0].Severity != models.SeverityLow {
		t.Errorf("expected LOW severity, got %s", result.Findings[0].Severity)
	}
}

func TestGCPScanner_HandlesJSONParseError(t *testing.T) {
	s := newMockGCP()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		return "not valid json", "", 0
	}
	result := s.Scan()
	if !result.Skipped {
		t.Fatal("expected skipped=true on JSON parse error")
	}
	if result.SkipReason == nil || !strings.Contains(*result.SkipReason, "parse error") {
		t.Errorf("skip reason should mention 'parse error', got: %v", result.SkipReason)
	}
}

func TestGCPScanner_DoesNotFlagRolesHeldByOtherPrincipals(t *testing.T) {
	activeAccount := "viewer@example.com"
	iamPolicy := map[string]interface{}{
		"bindings": []interface{}{
			map[string]interface{}{
				"role":    "roles/owner",
				"members": []string{"user:admin@example.com", "serviceAccount:sa@project.iam.gserviceaccount.com"},
			},
			map[string]interface{}{
				"role":    "roles/viewer",
				"members": []string{"user:" + activeAccount},
			},
		},
	}
	iamJSON, _ := json.Marshal(iamPolicy)

	s := newMockGCP()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if sliceContainsStr(cmd, "auth") && sliceContainsStr(cmd, "list") {
			// No "type" field — will build both user: and serviceAccount: candidates
			b, _ := json.Marshal([]interface{}{map[string]string{"account": activeAccount, "status": "ACTIVE"}})
			return string(b), "", 0
		}
		if sliceContainsStr(cmd, "get-value") {
			return "my-project", "", 0
		}
		if sliceContainsStr(cmd, "get-iam-policy") {
			return string(iamJSON), "", 0
		}
		return "", "unexpected", 1
	}
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	if len(result.Findings) != 0 {
		t.Errorf("must not flag roles held by other principals, got %d findings", len(result.Findings))
	}
}

func TestGCPScanner_FindsOwnerRoleForServiceAccount(t *testing.T) {
	saAccount := "my-sa@my-project.iam.gserviceaccount.com"
	s := newMockGCP()
	s.RunCommandFn = makeMockGCPRun(
		gcpAuthJSON(saAccount, "SERVICE_ACCOUNT"),
		"my-project",
		gcpIAMJSON([]string{"roles/owner"}, saAccount, "serviceAccount"),
	)
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(result.Findings))
	}
	if result.Findings[0].Resource != "roles/owner" || result.Findings[0].Severity != models.SeverityHigh {
		t.Errorf("expected HIGH roles/owner finding, got %s/%s", result.Findings[0].Resource, result.Findings[0].Severity)
	}
}

func TestGCPScanner_NoFalsePositiveWhenSAHoldsRoleButUserIsActive(t *testing.T) {
	userAccount := "user@example.com"
	saAccount := "other-sa@project.iam.gserviceaccount.com"

	iamPolicy := map[string]interface{}{
		"bindings": []interface{}{
			map[string]interface{}{
				"role":    "roles/owner",
				"members": []string{"serviceAccount:" + saAccount},
			},
			map[string]interface{}{
				"role":    "roles/viewer",
				"members": []string{"user:" + userAccount},
			},
		},
	}
	iamJSON, _ := json.Marshal(iamPolicy)

	s := newMockGCP()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if sliceContainsStr(cmd, "auth") && sliceContainsStr(cmd, "list") {
			return gcpAuthJSON(userAccount, "USER"), "", 0
		}
		if sliceContainsStr(cmd, "get-value") {
			return "my-project", "", 0
		}
		if sliceContainsStr(cmd, "get-iam-policy") {
			return string(iamJSON), "", 0
		}
		return "", "unexpected", 1
	}
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	if len(result.Findings) != 0 {
		t.Errorf("active user must not inherit service account's role, got %d findings", len(result.Findings))
	}
}

func TestGCPScanner_MissingTypeFieldChecksBothPrefixesSABinding(t *testing.T) {
	// auth list deliberately omits 'type' key — scanner must check both prefixes
	saAccount := "ci-sa@my-project.iam.gserviceaccount.com"
	authJSON, _ := json.Marshal([]interface{}{map[string]string{"account": saAccount, "status": "ACTIVE"}})

	iamPolicy := map[string]interface{}{
		"bindings": []interface{}{
			map[string]interface{}{
				"role":    "roles/owner",
				"members": []string{"serviceAccount:" + saAccount},
			},
		},
	}
	iamJSON, _ := json.Marshal(iamPolicy)

	s := newMockGCP()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if sliceContainsStr(cmd, "auth") && sliceContainsStr(cmd, "list") {
			return string(authJSON), "", 0
		}
		if sliceContainsStr(cmd, "get-value") {
			return "my-project", "", 0
		}
		if sliceContainsStr(cmd, "get-iam-policy") {
			return string(iamJSON), "", 0
		}
		return "", "unexpected", 1
	}
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	if len(result.Findings) != 1 {
		t.Fatalf("must detect high-risk role when type field is absent (SA binding), got %d findings", len(result.Findings))
	}
	if result.Findings[0].Resource != "roles/owner" || result.Findings[0].Severity != models.SeverityHigh {
		t.Errorf("expected HIGH roles/owner finding, got %s/%s", result.Findings[0].Resource, result.Findings[0].Severity)
	}
}

func TestGCPScanner_MissingTypeFieldChecksBothPrefixesUserBinding(t *testing.T) {
	// auth list deliberately omits 'type' key — scanner must check both prefixes
	userAccount := "admin@example.com"
	authJSON, _ := json.Marshal([]interface{}{map[string]string{"account": userAccount, "status": "ACTIVE"}})

	iamPolicy := map[string]interface{}{
		"bindings": []interface{}{
			map[string]interface{}{
				"role":    "roles/editor",
				"members": []string{"user:" + userAccount},
			},
		},
	}
	iamJSON, _ := json.Marshal(iamPolicy)

	s := newMockGCP()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if sliceContainsStr(cmd, "auth") && sliceContainsStr(cmd, "list") {
			return string(authJSON), "", 0
		}
		if sliceContainsStr(cmd, "get-value") {
			return "my-project", "", 0
		}
		if sliceContainsStr(cmd, "get-iam-policy") {
			return string(iamJSON), "", 0
		}
		return "", "unexpected", 1
	}
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	if len(result.Findings) != 1 {
		t.Fatalf("must detect high-risk role when type field is absent (user binding), got %d findings", len(result.Findings))
	}
	if result.Findings[0].Resource != "roles/editor" || result.Findings[0].Severity != models.SeverityHigh {
		t.Errorf("expected HIGH roles/editor finding, got %s/%s", result.Findings[0].Resource, result.Findings[0].Severity)
	}
}
