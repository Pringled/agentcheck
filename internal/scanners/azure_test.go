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

const azureObjectID = "obj-uuid-456"

func azureAccountJSON(subscriptionID, subscriptionName, userName string) string {
	data := map[string]interface{}{
		"id":        subscriptionID,
		"name":      subscriptionName,
		"isDefault": true,
		"state":     "Enabled",
		"user":      map[string]string{"name": userName, "type": "user"},
		"tenantId":  "tenant-uuid",
	}
	b, _ := json.Marshal(data)
	return string(b)
}

func azureObjectIDResponse(objectID string) (string, string, int) {
	return objectID + "\n", "", 0
}

func azureObjectIDFailure() (string, string, int) {
	return "", "ERROR: AADSTS65002", 1
}

func azureRoleAssignmentsJSON(roleNames []string, subID, principalName string) string {
	type assignment struct {
		RoleDefinitionName string `json:"roleDefinitionName"`
		Scope              string `json:"scope"`
		PrincipalName      string `json:"principalName"`
		PrincipalType      string `json:"principalType"`
	}
	assignments := make([]assignment, len(roleNames))
	for i, role := range roleNames {
		assignments[i] = assignment{
			RoleDefinitionName: role,
			Scope:              "/subscriptions/" + subID,
			PrincipalName:      principalName,
			PrincipalType:      "User",
		}
	}
	b, _ := json.Marshal(assignments)
	return string(b)
}

type azureMockConfig struct {
	accountJSON  string
	objectID     string
	objectIDFail bool
	rolesJSON    string
	rolesFail    bool
}

func newMockAzure() *scanners.AzureScanner {
	return &scanners.AzureScanner{}
}

func makeMockAzureRun(cfg azureMockConfig) func([]string) (string, string, int) {
	return func(cmd []string) (string, string, int) {
		if sliceContainsStr(cmd, "account") && sliceContainsStr(cmd, "show") {
			return cfg.accountJSON, "", 0
		}
		if sliceContainsStr(cmd, "signed-in-user") {
			if cfg.objectIDFail {
				return azureObjectIDFailure()
			}
			return azureObjectIDResponse(cfg.objectID)
		}
		if sliceContainsStr(cmd, "role") && sliceContainsStr(cmd, "assignment") {
			if cfg.rolesFail {
				return "", "AuthorizationFailed", 1
			}
			return cfg.rolesJSON, "", 0
		}
		return "", "unexpected", 1
	}
}

// --- installation / auth skip tests ---

func TestAzureScanner_SkipsWhenNotInstalled(t *testing.T) {
	s := newMockAzure()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		return "", "Command not found: az", constants.RCNotFound
	}
	result := s.Scan()
	if !result.Skipped {
		t.Fatal("expected skipped=true")
	}
	if result.SkipReason == nil || !strings.Contains(*result.SkipReason, "not installed") {
		t.Errorf("skip reason should mention 'not installed', got: %v", result.SkipReason)
	}
}

func TestAzureScanner_SkipsWhenAccountShowTimesOut(t *testing.T) {
	s := newMockAzure()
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

func TestAzureScanner_SkipsWhenNotLoggedIn(t *testing.T) {
	s := newMockAzure()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		return "", "Please run 'az login'", 1
	}
	result := s.Scan()
	if !result.Skipped {
		t.Fatal("expected skipped=true")
	}
}

// --- happy path: object-ID scoping (server-side) ---

func TestAzureScanner_EmptyWhenNoHighRiskRoles(t *testing.T) {
	s := newMockAzure()
	s.RunCommandFn = makeMockAzureRun(azureMockConfig{
		accountJSON: azureAccountJSON("sub-uuid-123", "My Subscription", "user@example.com"),
		objectID:    azureObjectID,
		rolesJSON:   azureRoleAssignmentsJSON([]string{"Reader", "Storage Blob Data Reader"}, "sub-uuid-123", "user@example.com"),
	})
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(result.Findings))
	}
}

func TestAzureScanner_FindsOwnerRole(t *testing.T) {
	s := newMockAzure()
	s.RunCommandFn = makeMockAzureRun(azureMockConfig{
		accountJSON: azureAccountJSON("sub-uuid-123", "My Subscription", "user@example.com"),
		objectID:    azureObjectID,
		rolesJSON:   azureRoleAssignmentsJSON([]string{"Owner"}, "sub-uuid-123", "user@example.com"),
	})
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	found := false
	for _, f := range result.Findings {
		if f.Resource == "Owner" && f.Severity == models.SeverityHigh {
			found = true
		}
	}
	if !found {
		t.Error("expected HIGH finding for Owner role")
	}
}

func TestAzureScanner_FindsContributorRole(t *testing.T) {
	s := newMockAzure()
	s.RunCommandFn = makeMockAzureRun(azureMockConfig{
		accountJSON: azureAccountJSON("sub-uuid-123", "My Subscription", "user@example.com"),
		objectID:    azureObjectID,
		rolesJSON:   azureRoleAssignmentsJSON([]string{"Contributor"}, "sub-uuid-123", "user@example.com"),
	})
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	found := false
	for _, f := range result.Findings {
		if f.Resource == "Contributor" && f.Severity == models.SeverityHigh {
			found = true
		}
	}
	if !found {
		t.Error("expected HIGH finding for Contributor role")
	}
}

func TestAzureScanner_IgnoresReaderRole(t *testing.T) {
	s := newMockAzure()
	s.RunCommandFn = makeMockAzureRun(azureMockConfig{
		accountJSON: azureAccountJSON("sub-uuid-123", "My Subscription", "user@example.com"),
		objectID:    azureObjectID,
		rolesJSON:   azureRoleAssignmentsJSON([]string{"Reader"}, "sub-uuid-123", "user@example.com"),
	})
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings for Reader role, got %d", len(result.Findings))
	}
}

func TestAzureScanner_EmptyRoleListIsClean(t *testing.T) {
	s := newMockAzure()
	s.RunCommandFn = makeMockAzureRun(azureMockConfig{
		accountJSON: azureAccountJSON("sub-uuid-123", "My Subscription", "user@example.com"),
		objectID:    azureObjectID,
		rolesJSON:   "[]",
	})
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings for empty role list, got %d", len(result.Findings))
	}
}

func TestAzureScanner_ObjectIDPassedToRoleList(t *testing.T) {
	s := newMockAzure()
	var capturedCmds [][]string
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		cp := make([]string, len(cmd))
		copy(cp, cmd)
		capturedCmds = append(capturedCmds, cp)
		if sliceContainsStr(cmd, "account") && sliceContainsStr(cmd, "show") {
			return azureAccountJSON("sub-uuid-123", "My Subscription", "user@example.com"), "", 0
		}
		if sliceContainsStr(cmd, "signed-in-user") {
			return azureObjectIDResponse(azureObjectID)
		}
		if sliceContainsStr(cmd, "role") && sliceContainsStr(cmd, "assignment") {
			return "[]", "", 0
		}
		return "", "unexpected", 1
	}
	s.Scan()

	var roleCmds [][]string
	for _, c := range capturedCmds {
		if sliceContainsStr(c, "role") && sliceContainsStr(c, "assignment") {
			roleCmds = append(roleCmds, c)
		}
	}
	if len(roleCmds) != 1 {
		t.Fatalf("expected 1 role assignment call, got %d", len(roleCmds))
	}
	if !sliceContainsStr(roleCmds[0], "--assignee-object-id") {
		t.Error("expected --assignee-object-id flag in role assignment command")
	}
	if !sliceContainsStr(roleCmds[0], azureObjectID) {
		t.Errorf("expected object ID %s in role assignment command", azureObjectID)
	}
}

func TestAzureScanner_DetectsGroupInheritedRoleViaObjectID(t *testing.T) {
	// Server returns an Owner assignment whose principalName is a GROUP,
	// not the signed-in user — typical for group-inherited access.
	groupAssignment := []map[string]string{
		{
			"roleDefinitionName": "Owner",
			"scope":              "/subscriptions/sub-uuid-123",
			"principalName":      "DevOps-Team@example.com", // group, not the user
			"principalType":      "Group",
		},
	}
	groupJSON, _ := json.Marshal(groupAssignment)

	s := newMockAzure()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if sliceContainsStr(cmd, "account") && sliceContainsStr(cmd, "show") {
			return azureAccountJSON("sub-uuid-123", "My Subscription", "user@example.com"), "", 0
		}
		if sliceContainsStr(cmd, "signed-in-user") {
			return azureObjectIDResponse(azureObjectID)
		}
		if sliceContainsStr(cmd, "role") && sliceContainsStr(cmd, "assignment") {
			return string(groupJSON), "", 0
		}
		return "", "unexpected", 1
	}
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	var ownerFindings []models.Finding
	for _, f := range result.Findings {
		if f.Resource == "Owner" {
			ownerFindings = append(ownerFindings, f)
		}
	}
	if len(ownerFindings) != 1 {
		t.Fatalf("expected 1 Owner finding (group-inherited), got %d", len(ownerFindings))
	}
	if ownerFindings[0].Severity != models.SeverityHigh {
		t.Errorf("expected HIGH severity, got %s", ownerFindings[0].Severity)
	}
}

// --- fallback path: object-ID unavailable ---

func TestAzureScanner_FallbackEmitsUncertaintyFindingWhenObjectIDUnavailable(t *testing.T) {
	s := newMockAzure()
	s.RunCommandFn = makeMockAzureRun(azureMockConfig{
		accountJSON:  azureAccountJSON("sub-uuid-123", "My Subscription", "user@example.com"),
		objectIDFail: true,
		rolesJSON:    azureRoleAssignmentsJSON([]string{"Reader"}, "sub-uuid-123", "user@example.com"),
	})
	result := s.Scan()
	var lowFindings []models.Finding
	for _, f := range result.Findings {
		if f.Severity == models.SeverityLow {
			lowFindings = append(lowFindings, f)
		}
	}
	if len(lowFindings) != 1 {
		t.Fatalf("expected 1 LOW finding, got %d", len(lowFindings))
	}
	if !strings.Contains(lowFindings[0].Description, "group") {
		t.Errorf("LOW finding description should mention 'group', got: %s", lowFindings[0].Description)
	}
}

func TestAzureScanner_FallbackStillFlagsDirectHighRiskRole(t *testing.T) {
	s := newMockAzure()
	s.RunCommandFn = makeMockAzureRun(azureMockConfig{
		accountJSON:  azureAccountJSON("sub-uuid-123", "My Subscription", "user@example.com"),
		objectIDFail: true,
		rolesJSON:    azureRoleAssignmentsJSON([]string{"Owner"}, "sub-uuid-123", "user@example.com"),
	})
	result := s.Scan()
	found := false
	for _, f := range result.Findings {
		if f.Resource == "Owner" && f.Severity == models.SeverityHigh {
			found = true
		}
	}
	if !found {
		t.Error("expected HIGH finding for Owner in fallback path")
	}
}

func TestAzureScanner_FallbackDoesNotFlagRolesHeldByOtherPrincipals(t *testing.T) {
	// Owner is assigned to a service principal, not the signed-in user
	assignments := []map[string]string{
		{
			"roleDefinitionName": "Owner",
			"scope":              "/subscriptions/sub-uuid-123",
			"principalName":      "other-service-principal@example.com",
			"principalType":      "ServicePrincipal",
		},
		{
			"roleDefinitionName": "Reader",
			"scope":              "/subscriptions/sub-uuid-123",
			"principalName":      "user@example.com",
			"principalType":      "User",
		},
	}
	rolesJSON, _ := json.Marshal(assignments)

	s := newMockAzure()
	s.RunCommandFn = makeMockAzureRun(azureMockConfig{
		accountJSON:  azureAccountJSON("sub-uuid-123", "My Subscription", "user@example.com"),
		objectIDFail: true,
		rolesJSON:    string(rolesJSON),
	})
	result := s.Scan()

	var highFindings []models.Finding
	for _, f := range result.Findings {
		if f.Severity == models.SeverityHigh {
			highFindings = append(highFindings, f)
		}
	}
	if len(highFindings) != 0 {
		t.Errorf("must not flag roles held by other principals in fallback path, got %d HIGH findings", len(highFindings))
	}
}

// --- other edge cases ---

func TestAzureScanner_LowFindingWhenRolesUnavailable(t *testing.T) {
	s := newMockAzure()
	s.RunCommandFn = makeMockAzureRun(azureMockConfig{
		accountJSON: azureAccountJSON("sub-uuid-123", "My Subscription", "user@example.com"),
		objectID:    azureObjectID,
		rolesFail:   true,
	})
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false (should return LOW finding, not skip)")
	}
	found := false
	for _, f := range result.Findings {
		if f.Severity == models.SeverityLow {
			found = true
		}
	}
	if !found {
		t.Error("expected LOW finding when role listing fails")
	}
}

func TestAzureScanner_HandlesJSONParseError(t *testing.T) {
	s := newMockAzure()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		return "WARNING: not json output", "", 0
	}
	result := s.Scan()
	if !result.Skipped {
		t.Fatal("expected skipped=true on JSON parse error")
	}
	if result.SkipReason == nil || !strings.Contains(*result.SkipReason, "parse error") {
		t.Errorf("skip reason should mention 'parse error', got: %v", result.SkipReason)
	}
}

func TestAzureScanner_SkipsRoleEnumerationWhenUserIdentityUnknown(t *testing.T) {
	// Account response with no user.name — managed identity / MSI context
	accountNoUser := map[string]interface{}{
		"id":        "sub-uuid-123",
		"name":      "My Subscription",
		"isDefault": true,
		"state":     "Enabled",
		"user":      map[string]interface{}{}, // name is absent
		"tenantId":  "tenant-uuid",
	}
	accountJSON, _ := json.Marshal(accountNoUser)

	callCount := 0
	s := newMockAzure()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if sliceContainsStr(cmd, "account") && sliceContainsStr(cmd, "show") {
			return string(accountJSON), "", 0
		}
		// Role assignment list and object-id lookup must never be called
		callCount++
		return `[{"roleDefinitionName":"Owner","principalName":"someone@example.com","scope":"/subscriptions/sub-uuid-123"}]`, "", 0
	}
	result := s.Scan()

	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d", len(result.Findings))
	}
	if result.Findings[0].Severity != models.SeverityLow {
		t.Errorf("expected LOW severity, got %s", result.Findings[0].Severity)
	}
	if !strings.Contains(result.Findings[0].Description, "identity could not be determined") {
		t.Errorf("description should mention 'identity could not be determined', got: %s", result.Findings[0].Description)
	}
	if callCount != 0 {
		t.Errorf("role assignment list must not be called when user identity is unknown, got %d extra calls", callCount)
	}
}
