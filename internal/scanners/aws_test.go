package scanners

import (
	"encoding/json"
	"testing"

	"github.com/Pringled/agentguard-go/internal/constants"
	"github.com/Pringled/agentguard-go/internal/models"
)

// --- helpers ---

func awsCallerIdentityJSON(arn, account string) string {
	b, _ := json.Marshal(map[string]string{
		"UserId":  "AIDAEXAMPLE",
		"Account": account,
		"Arn":     arn,
	})
	return string(b)
}

func awsAttachedPoliciesJSON(policyNames []string) string {
	type policy struct {
		PolicyName string `json:"PolicyName"`
		PolicyArn  string `json:"PolicyArn"`
	}
	policies := make([]policy, len(policyNames))
	for i, name := range policyNames {
		policies[i] = policy{PolicyName: name, PolicyArn: "arn:aws:iam::aws:policy/" + name}
	}
	b, _ := json.Marshal(map[string]interface{}{
		"AttachedPolicies": policies,
		"IsTruncated":      false,
	})
	return string(b)
}

func newMockAWS() *AWSScanner {
	s := &AWSScanner{} // no real RunCommand wired — tests set RunCommandFn directly
	return s
}

// --- parseARN unit tests ---

func TestParseARN_User(t *testing.T) {
	idType, name := parseARN("arn:aws:iam::123456789012:user/DevAdmin")
	if idType != "user" || name != "DevAdmin" {
		t.Errorf("got (%s, %s), want (user, DevAdmin)", idType, name)
	}
}

func TestParseARN_AssumedRole(t *testing.T) {
	idType, name := parseARN("arn:aws:sts::123456789012:assumed-role/MyRole/my-session")
	if idType != "role" || name != "MyRole" {
		t.Errorf("got (%s, %s), want (role, MyRole)", idType, name)
	}
}

func TestParseARN_Root(t *testing.T) {
	idType, name := parseARN("arn:aws:iam::123456789012:root")
	if idType != "root" || name != "root" {
		t.Errorf("got (%s, %s), want (root, root)", idType, name)
	}
}

func TestParseARN_Unknown(t *testing.T) {
	idType, _ := parseARN("arn:aws:some:other:format")
	if idType != "unknown" {
		t.Errorf("got %s, want unknown", idType)
	}
}

// --- scanner integration tests ---

func TestAWSScanner_SkipsWhenNotInstalled(t *testing.T) {
	s := newMockAWS()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		return "", "Command not found: aws", constants.RCNotFound
	}
	result := s.Scan()
	if !result.Skipped {
		t.Fatal("expected skipped=true")
	}
	if result.SkipReason == nil || !contains(*result.SkipReason, "not installed") {
		t.Errorf("skip reason should mention 'not installed', got: %v", result.SkipReason)
	}
}

func TestAWSScanner_SkipsWhenCallerIdentityTimesOut(t *testing.T) {
	s := newMockAWS()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		return "", "timed out", constants.RCTimeout
	}
	result := s.Scan()
	if !result.Skipped {
		t.Fatal("expected skipped=true")
	}
	if result.SkipReason == nil || !contains(*result.SkipReason, "timed out") {
		t.Errorf("skip reason should mention 'timed out', got: %v", result.SkipReason)
	}
}

func TestAWSScanner_SkipsWhenNotConfigured(t *testing.T) {
	s := newMockAWS()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		return "", "Unable to locate credentials", 255
	}
	result := s.Scan()
	if !result.Skipped {
		t.Fatal("expected skipped=true")
	}
}

func TestAWSScanner_EmptyWhenNoHighRiskPolicies(t *testing.T) {
	userARN := "arn:aws:iam::123456789012:user/ReadOnlyUser"
	s := newMockAWS()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if sliceContains(cmd, "get-caller-identity") {
			return awsCallerIdentityJSON(userARN, "123456789012"), "", 0
		}
		if sliceContains(cmd, "list-attached-user-policies") {
			return awsAttachedPoliciesJSON([]string{"ReadOnlyAccess"}), "", 0
		}
		return "", "unexpected", 1
	}
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(result.Findings))
	}
}

func TestAWSScanner_FindsAdministratorAccess(t *testing.T) {
	userARN := "arn:aws:iam::123456789012:user/DevAdmin"
	s := newMockAWS()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if sliceContains(cmd, "get-caller-identity") {
			return awsCallerIdentityJSON(userARN, "123456789012"), "", 0
		}
		if sliceContains(cmd, "list-attached-user-policies") {
			return awsAttachedPoliciesJSON([]string{"AdministratorAccess"}), "", 0
		}
		return "", "unexpected", 1
	}
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	if len(result.Findings) == 0 {
		t.Fatal("expected at least one finding")
	}
	found := false
	for _, f := range result.Findings {
		if f.Resource == "AdministratorAccess" {
			found = true
			if f.Severity != models.SeverityHigh {
				t.Errorf("expected HIGH severity, got %s", f.Severity)
			}
		}
	}
	if !found {
		t.Error("expected finding with resource=AdministratorAccess")
	}
}

func TestAWSScanner_CriticalFindingForRoot(t *testing.T) {
	rootARN := "arn:aws:iam::123456789012:root"
	callCount := 0
	s := newMockAWS()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		callCount++
		if sliceContains(cmd, "get-caller-identity") {
			return awsCallerIdentityJSON(rootARN, "123456789012"), "", 0
		}
		return "", "should not be called", 1
	}
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	if len(result.Findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d", len(result.Findings))
	}
	if result.Findings[0].Severity != models.SeverityCritical {
		t.Errorf("expected CRITICAL severity, got %s", result.Findings[0].Severity)
	}
	if result.Findings[0].Resource != "root" {
		t.Errorf("expected resource=root, got %s", result.Findings[0].Resource)
	}
	// Root must not trigger any additional IAM call
	if callCount != 1 {
		t.Errorf("expected exactly 1 subprocess call for root, got %d", callCount)
	}
}

func TestAWSScanner_RoutesAssumedRoleCorrectly(t *testing.T) {
	roleARN := "arn:aws:sts::123456789012:assumed-role/MyRole/my-session"
	var usedCmds [][]string
	s := newMockAWS()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		cp := make([]string, len(cmd))
		copy(cp, cmd)
		usedCmds = append(usedCmds, cp)
		if sliceContains(cmd, "get-caller-identity") {
			return awsCallerIdentityJSON(roleARN, "123456789012"), "", 0
		}
		if sliceContains(cmd, "list-attached-role-policies") {
			return awsAttachedPoliciesJSON([]string{}), "", 0
		}
		return "", "unexpected", 1
	}
	s.Scan()

	var rolePolicyCmds [][]string
	for _, c := range usedCmds {
		if sliceContains(c, "list-attached-role-policies") {
			rolePolicyCmds = append(rolePolicyCmds, c)
		}
	}
	if len(rolePolicyCmds) != 1 {
		t.Fatalf("expected 1 list-attached-role-policies call, got %d", len(rolePolicyCmds))
	}
	cmd := rolePolicyCmds[0]
	if !sliceContains(cmd, "--role-name") {
		t.Error("expected --role-name flag in command")
	}
	if !sliceContains(cmd, "MyRole") {
		t.Error("expected MyRole in command")
	}
	// Session name must NOT be used
	if sliceContains(cmd, "my-session") {
		t.Error("session name must not appear in command")
	}
}

func TestAWSScanner_FindsPowerUserAccess(t *testing.T) {
	userARN := "arn:aws:iam::123456789012:user/DevUser"
	s := newMockAWS()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if sliceContains(cmd, "get-caller-identity") {
			return awsCallerIdentityJSON(userARN, "123456789012"), "", 0
		}
		if sliceContains(cmd, "list-attached-user-policies") {
			return awsAttachedPoliciesJSON([]string{"PowerUserAccess"}), "", 0
		}
		return "", "unexpected", 1
	}
	result := s.Scan()
	if result.Skipped {
		t.Fatal("expected skipped=false")
	}
	found := false
	for _, f := range result.Findings {
		if f.Resource == "PowerUserAccess" && f.Severity == models.SeverityHigh {
			found = true
		}
	}
	if !found {
		t.Error("expected HIGH finding for PowerUserAccess")
	}
}

func TestAWSScanner_HandlesJSONParseError(t *testing.T) {
	s := newMockAWS()
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		return "not valid json", "", 0
	}
	result := s.Scan()
	if !result.Skipped {
		t.Fatal("expected skipped=true on JSON parse error")
	}
}

// --- helpers shared across cloud scanner tests ---

// contains checks whether substr appears in s (case-insensitive).
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > 0 && containsLower(s, substr))
}

func containsLower(s, substr string) bool {
	sl := toLower(s)
	subl := toLower(substr)
	for i := 0; i <= len(sl)-len(subl); i++ {
		if sl[i:i+len(subl)] == subl {
			return true
		}
	}
	return false
}

func toLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// sliceContains reports whether elem is in slice.
func sliceContains(slice []string, elem string) bool {
	for _, s := range slice {
		if s == elem {
			return true
		}
	}
	return false
}
