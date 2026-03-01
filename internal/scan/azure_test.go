package scan_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Pringled/agentscan/internal/models"
	"github.com/Pringled/agentscan/internal/scan"
)

// ---------------------------------------------------------------------------
// AzureScanner test helpers
// ---------------------------------------------------------------------------

type azureAccountPayload struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	User struct {
		Name string `json:"name"`
	} `json:"user"`
}

func azureAccountJSON(subID, subName, userName string) string {
	acc := azureAccountPayload{ID: subID, Name: subName}
	acc.User.Name = userName
	b, _ := json.Marshal(acc)
	return string(b)
}

type azureRolePayload struct {
	RoleDefinitionName string `json:"roleDefinitionName"`
	Scope              string `json:"scope"`
	PrincipalName      string `json:"principalName"`
}

func azureRolesJSON(roles []azureRolePayload) string {
	b, _ := json.Marshal(roles)
	return string(b)
}

// mockAzure builds a RunCommandFn for the AzureScanner.
func mockAzure(
	accountJSON string, accountRC int,
	objectIDOut string, objectIDRC int,
	rolesJSON string, rolesRC int,
) func([]string) (string, string, int) {
	return func(cmd []string) (string, string, int) {
		if len(cmd) < 2 {
			return "", "", scan.RCNotFound
		}
		switch {
		case cmd[0] == "az" && cmd[1] == "account":
			return accountJSON, "", accountRC
		case cmd[0] == "az" && cmd[1] == "ad":
			return objectIDOut, "", objectIDRC
		case cmd[0] == "az" && cmd[1] == "role":
			return rolesJSON, "", rolesRC
		}
		return "", "", scan.RCNotFound
	}
}

// ---------------------------------------------------------------------------
// AzureScanner — skip conditions
// ---------------------------------------------------------------------------

func TestAzureScanner_SkippedWhenNotInstalled(t *testing.T) {
	s := scan.NewAzureScanner()
	s.RunCommandFn = mockRC("", "", scan.RCNotFound)
	result := s.Scan()
	if !result.Skipped {
		t.Error("expected skipped=true when az CLI not installed")
	}
	if result.SkipReason == nil || *result.SkipReason == "" {
		t.Error("SkipReason must be set when az CLI not installed")
	}
}

func TestAzureScanner_SkippedOnTimeout(t *testing.T) {
	s := scan.NewAzureScanner()
	s.RunCommandFn = mockRC("", "", scan.RCTimeout)
	result := s.Scan()
	if !result.Skipped {
		t.Error("expected skipped=true on timeout")
	}
}

func TestAzureScanner_SkippedWhenNotLoggedIn(t *testing.T) {
	s := scan.NewAzureScanner()
	s.RunCommandFn = mockRC("", "Please run az login", 1)
	result := s.Scan()
	if !result.Skipped {
		t.Error("expected skipped=true when not logged in")
	}
}

// ---------------------------------------------------------------------------
// AzureScanner — missing signed-in user
// ---------------------------------------------------------------------------

func TestAzureScanner_MissingUserNameProducesUncertainFinding(t *testing.T) {
	// account show returns valid JSON but user.name is empty.
	accountPayload := azureAccountJSON("sub-id-123", "my-sub", "")
	s := scan.NewAzureScanner()
	s.RunCommandFn = mockAzure(accountPayload, 0, "", 1, "", 1)
	result := s.Scan()

	if result.Skipped {
		t.Error("should not be skipped when account show succeeds")
	}
	found := false
	for _, f := range result.Findings {
		if f.Severity == models.SeverityUncertain && f.Resource == "sub-id-123" {
			found = true
		}
	}
	if !found {
		t.Errorf("expected UNCERTAIN finding for missing user.name; got %v", resourceSet(result.Findings))
	}
}

// ---------------------------------------------------------------------------
// AzureScanner — high-risk roles via object ID (server-side scoping)
// ---------------------------------------------------------------------------

func TestAzureScanner_OwnerRoleViaObjectID(t *testing.T) {
	accountPayload := azureAccountJSON("sub-id-123", "my-sub", "alice@example.com")
	roles := azureRolesJSON([]azureRolePayload{
		{RoleDefinitionName: "Owner", Scope: "/subscriptions/sub-id-123", PrincipalName: "alice@example.com"},
	})
	s := scan.NewAzureScanner()
	s.RunCommandFn = mockAzure(accountPayload, 0, "obj-abc-123\n", 0, roles, 0)
	result := s.Scan()

	if result.Skipped {
		t.Error("expected skipped=false for authenticated user")
	}
	assertResource(t, result.Findings, "Owner")
	for _, f := range result.Findings {
		if f.Resource == "Owner" && f.Severity != models.SeverityHigh {
			t.Errorf("Owner role severity = %v; want HIGH", f.Severity)
		}
	}
}

func TestAzureScanner_ContributorRole(t *testing.T) {
	accountPayload := azureAccountJSON("sub-id-123", "my-sub", "bob@example.com")
	roles := azureRolesJSON([]azureRolePayload{
		{RoleDefinitionName: "Contributor", Scope: "/subscriptions/sub-id-123", PrincipalName: "bob@example.com"},
	})
	s := scan.NewAzureScanner()
	s.RunCommandFn = mockAzure(accountPayload, 0, "obj-def-456\n", 0, roles, 0)
	result := s.Scan()
	assertResource(t, result.Findings, "Contributor")
}

func TestAzureScanner_NoHighRiskRole(t *testing.T) {
	accountPayload := azureAccountJSON("sub-id-123", "my-sub", "carol@example.com")
	roles := azureRolesJSON([]azureRolePayload{
		{RoleDefinitionName: "Reader", Scope: "/subscriptions/sub-id-123", PrincipalName: "carol@example.com"},
	})
	s := scan.NewAzureScanner()
	s.RunCommandFn = mockAzure(accountPayload, 0, "obj-ghi-789\n", 0, roles, 0)
	result := s.Scan()
	if result.Skipped {
		t.Error("expected skipped=false")
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings for Reader role; got %v", resourceSet(result.Findings))
	}
}

// ---------------------------------------------------------------------------
// AzureScanner — fallback (no object ID, client-side principalName filter)
// ---------------------------------------------------------------------------

func TestAzureScanner_FallbackFilterMatchingUser(t *testing.T) {
	// object-ID resolution fails (objectIDRC = 1) → client-side filter
	accountPayload := azureAccountJSON("sub-id-123", "my-sub", "alice@example.com")
	roles := azureRolesJSON([]azureRolePayload{
		{RoleDefinitionName: "Owner", Scope: "/subscriptions/sub-id-123", PrincipalName: "alice@example.com"},
		{RoleDefinitionName: "Owner", Scope: "/subscriptions/sub-id-123", PrincipalName: "other@example.com"},
	})
	s := scan.NewAzureScanner()
	s.RunCommandFn = mockAzure(accountPayload, 0, "", 1, roles, 0)
	result := s.Scan()

	// Should contain the fallback uncertainty UNCERTAIN finding + the Owner HIGH finding.
	var foundOwner, foundUncertain bool
	for _, f := range result.Findings {
		if f.Resource == "Owner" && f.Severity == models.SeverityHigh {
			foundOwner = true
		}
		if f.Severity == models.SeverityUncertain {
			foundUncertain = true
		}
	}
	if !foundOwner {
		t.Error("expected Owner HIGH finding in client-side fallback path")
	}
	if !foundUncertain {
		t.Error("expected UNCERTAIN uncertainty finding in fallback path")
	}
}

func TestAzureScanner_FallbackFilterNonMatchingUser(t *testing.T) {
	// object-ID fails and only "other" has Owner; alice should see no Owner finding.
	accountPayload := azureAccountJSON("sub-id-123", "my-sub", "alice@example.com")
	roles := azureRolesJSON([]azureRolePayload{
		{RoleDefinitionName: "Owner", Scope: "/subscriptions/sub-id-123", PrincipalName: "other@example.com"},
	})
	s := scan.NewAzureScanner()
	s.RunCommandFn = mockAzure(accountPayload, 0, "", 1, roles, 0)
	result := s.Scan()

	for _, f := range result.Findings {
		if f.Resource == "Owner" && f.Severity == models.SeverityHigh {
			t.Error("Owner HIGH finding should not appear when alice doesn't have the role")
		}
	}
}

// ---------------------------------------------------------------------------
// AzureScanner — role listing failure
// ---------------------------------------------------------------------------

func TestAzureScanner_RoleListingFailureProducesUncertainFinding(t *testing.T) {
	accountPayload := azureAccountJSON("sub-id-123", "my-sub", "alice@example.com")
	s := scan.NewAzureScanner()
	s.RunCommandFn = mockAzure(accountPayload, 0, "obj-abc\n", 0, "", 1) // roles call fails
	result := s.Scan()

	if result.Skipped {
		t.Error("should not skip when role listing fails")
	}
	found := false
	for _, f := range result.Findings {
		if f.Severity == models.SeverityUncertain {
			found = true
		}
	}
	if !found {
		t.Errorf("expected UNCERTAIN finding when role listing fails; got %v", resourceSet(result.Findings))
	}
}

// ---------------------------------------------------------------------------
// AzureScanner — detail contains principal and scope
// ---------------------------------------------------------------------------

func TestAzureScanner_DetailContainsPrincipalAndScope(t *testing.T) {
	accountPayload := azureAccountJSON("sub-id-123", "my-sub", "alice@example.com")
	roles := azureRolesJSON([]azureRolePayload{
		{RoleDefinitionName: "Owner", Scope: "/subscriptions/sub-id-123", PrincipalName: "alice@example.com"},
	})
	s := scan.NewAzureScanner()
	s.RunCommandFn = mockAzure(accountPayload, 0, "obj-abc\n", 0, roles, 0)
	result := s.Scan()

	for _, f := range result.Findings {
		if f.Resource == "Owner" {
			if !strings.Contains(f.Detail, "alice@example.com") {
				t.Errorf("Detail should contain principal name; got %q", f.Detail)
			}
			if !strings.Contains(f.Detail, "/subscriptions/sub-id-123") {
				t.Errorf("Detail should contain scope; got %q", f.Detail)
			}
			return
		}
	}
	t.Error("no Owner finding")
}

// ---------------------------------------------------------------------------
// AzureScanner — SkipReason is *string (not plain string)
// ---------------------------------------------------------------------------

func TestAzureScanner_SkipReasonDereferenced(t *testing.T) {
	s := scan.NewAzureScanner()
	s.RunCommandFn = mockRC("", "", scan.RCNotFound)
	result := s.Scan()
	if result.SkipReason == nil {
		t.Fatal("SkipReason must not be nil when skipped")
	}
	if *result.SkipReason == "" {
		t.Error("*SkipReason must not be empty")
	}
	_ = fmt.Sprintf("skip reason: %s", *result.SkipReason) // dereference compiles OK
}
