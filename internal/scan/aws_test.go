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
// AWSScanner test helpers
// ---------------------------------------------------------------------------

// awsCallerIdentityJSON builds a minimal aws sts get-caller-identity JSON payload.
func awsCallerIdentityJSON(arn, account string) string {
	return fmt.Sprintf(`{"Arn":%q,"Account":%q,"UserId":"AIDA123"}`, arn, account)
}

// awsAttachedPoliciesJSON builds a minimal aws iam list-attached-*-policies JSON payload.
func awsAttachedPoliciesJSON(policyNames []string) string {
	type policy struct {
		PolicyName string `json:"PolicyName"`
		PolicyArn  string `json:"PolicyArn"`
	}
	policies := make([]policy, len(policyNames))
	for i, n := range policyNames {
		policies[i] = policy{PolicyName: n, PolicyArn: "arn:aws:iam::aws:policy/" + n}
	}
	b, _ := json.Marshal(map[string][]policy{"AttachedPolicies": policies})
	return string(b)
}

// mockAWS builds a RunCommandFn for the AWSScanner.
func mockAWS(identityJSON string, identityRC int, policyJSON string, policyRC int) func([]string) (string, string, int) {
	return func(cmd []string) (string, string, int) {
		if len(cmd) < 2 {
			return "", "", scan.RCNotFound
		}
		if cmd[0] == "aws" && cmd[1] == "sts" {
			return identityJSON, "", identityRC
		}
		if cmd[0] == "aws" && cmd[1] == "iam" {
			return policyJSON, "", policyRC
		}
		return "", "", scan.RCNotFound
	}
}

// ---------------------------------------------------------------------------
// ParseARN unit tests
// ---------------------------------------------------------------------------

func TestParseARN_Root(t *testing.T) {
	idType, name := scan.ParseARN("arn:aws:iam::123456789012:root")
	if idType != "root" || name != "root" {
		t.Errorf("ParseARN(root) = (%q, %q); want (root, root)", idType, name)
	}
}

func TestParseARN_User(t *testing.T) {
	idType, name := scan.ParseARN("arn:aws:iam::123456789012:user/alice")
	if idType != "user" || name != "alice" {
		t.Errorf("ParseARN(user) = (%q, %q); want (user, alice)", idType, name)
	}
}

func TestParseARN_AssumedRole(t *testing.T) {
	arn := "arn:aws:sts::123456789012:assumed-role/MyRole/session"
	idType, name := scan.ParseARN(arn)
	if idType != "role" || name != "MyRole" {
		t.Errorf("ParseARN(assumed-role) = (%q, %q); want (role, MyRole)", idType, name)
	}
}

func TestParseARN_Unknown(t *testing.T) {
	arn := "arn:aws:ec2::123456789012:instance/i-123"
	idType, name := scan.ParseARN(arn)
	if idType != "unknown" || name != arn {
		t.Errorf("ParseARN(unknown) = (%q, %q); want (unknown, %q)", idType, name, arn)
	}
}

// ---------------------------------------------------------------------------
// AWSScanner — skip conditions
// ---------------------------------------------------------------------------

func TestAWSScanner_SkippedWhenNotInstalled(t *testing.T) {
	s := scan.NewAWSScanner()
	s.RunCommandFn = mockRC("", "", scan.RCNotFound)
	result := s.Scan()
	if !result.Skipped {
		t.Error("expected skipped=true when aws CLI not installed")
	}
	if result.SkipReason == nil || *result.SkipReason == "" {
		t.Error("SkipReason must be set when aws CLI not installed")
	}
}

func TestAWSScanner_SkippedOnTimeout(t *testing.T) {
	s := scan.NewAWSScanner()
	s.RunCommandFn = mockRC("", "", scan.RCTimeout)
	result := s.Scan()
	if !result.Skipped {
		t.Error("expected skipped=true on timeout")
	}
}

func TestAWSScanner_SkippedWhenNotConfigured(t *testing.T) {
	s := scan.NewAWSScanner()
	s.RunCommandFn = mockRC("", "Unable to locate credentials", 1)
	result := s.Scan()
	if !result.Skipped {
		t.Error("expected skipped=true when credentials not configured")
	}
}

// ---------------------------------------------------------------------------
// AWSScanner — root account
// ---------------------------------------------------------------------------

func TestAWSScanner_RootAccount(t *testing.T) {
	arn := "arn:aws:iam::123456789012:root"
	s := scan.NewAWSScanner()
	s.RunCommandFn = mockAWS(awsCallerIdentityJSON(arn, "123456789012"), 0, "", scan.RCNotFound)
	result := s.Scan()

	if result.Skipped {
		t.Error("expected skipped=false for authenticated root account")
	}
	assertResource(t, result.Findings, "root")
	for _, f := range result.Findings {
		if f.Resource == "root" && f.Severity != models.SeverityCritical {
			t.Errorf("root account severity = %v; want CRITICAL", f.Severity)
		}
	}
}

// ---------------------------------------------------------------------------
// AWSScanner — IAM user with high-risk policy
// ---------------------------------------------------------------------------

func TestAWSScanner_UserAdministratorAccess(t *testing.T) {
	arn := "arn:aws:iam::123456789012:user/alice"
	s := scan.NewAWSScanner()
	s.RunCommandFn = mockAWS(
		awsCallerIdentityJSON(arn, "123456789012"), 0,
		awsAttachedPoliciesJSON([]string{"AdministratorAccess"}), 0,
	)
	result := s.Scan()

	if result.Skipped {
		t.Error("expected skipped=false for authenticated IAM user")
	}
	assertResource(t, result.Findings, "AdministratorAccess")
	for _, f := range result.Findings {
		if f.Resource == "AdministratorAccess" && f.Severity != models.SeverityHigh {
			t.Errorf("AdministratorAccess severity = %v; want HIGH", f.Severity)
		}
	}
}

func TestAWSScanner_UserPowerUserAccess(t *testing.T) {
	arn := "arn:aws:iam::123456789012:user/bob"
	s := scan.NewAWSScanner()
	s.RunCommandFn = mockAWS(
		awsCallerIdentityJSON(arn, "123456789012"), 0,
		awsAttachedPoliciesJSON([]string{"PowerUserAccess"}), 0,
	)
	result := s.Scan()
	assertResource(t, result.Findings, "PowerUserAccess")
}

func TestAWSScanner_UserNoHighRiskPolicy(t *testing.T) {
	arn := "arn:aws:iam::123456789012:user/alice"
	s := scan.NewAWSScanner()
	s.RunCommandFn = mockAWS(
		awsCallerIdentityJSON(arn, "123456789012"), 0,
		awsAttachedPoliciesJSON([]string{"AmazonS3ReadOnlyAccess"}), 0,
	)
	result := s.Scan()
	if result.Skipped {
		t.Error("expected skipped=false")
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings for non-high-risk policy; got %v", resourceSet(result.Findings))
	}
}

func TestAWSScanner_UserIAMCallFails(t *testing.T) {
	arn := "arn:aws:iam::123456789012:user/alice"
	s := scan.NewAWSScanner()
	s.RunCommandFn = mockAWS(
		awsCallerIdentityJSON(arn, "123456789012"), 0,
		"", 1, // IAM call fails
	)
	result := s.Scan()
	if result.Skipped {
		t.Error("expected skipped=false when IAM call fails (not skip, just no policy findings)")
	}
}

// ---------------------------------------------------------------------------
// AWSScanner — assumed role
// ---------------------------------------------------------------------------

func TestAWSScanner_AssumedRole_AdminAccess(t *testing.T) {
	arn := "arn:aws:sts::123456789012:assumed-role/AdminRole/session"
	s := scan.NewAWSScanner()
	s.RunCommandFn = mockAWS(
		awsCallerIdentityJSON(arn, "123456789012"), 0,
		awsAttachedPoliciesJSON([]string{"AdministratorAccess"}), 0,
	)
	result := s.Scan()
	assertResource(t, result.Findings, "AdministratorAccess")
}

// ---------------------------------------------------------------------------
// AWSScanner — ARN not in detail
// ---------------------------------------------------------------------------

func TestAWSScanner_DetailContainsARN(t *testing.T) {
	arn := "arn:aws:iam::123456789012:user/alice"
	s := scan.NewAWSScanner()
	s.RunCommandFn = mockAWS(
		awsCallerIdentityJSON(arn, "123456789012"), 0,
		awsAttachedPoliciesJSON([]string{"AdministratorAccess"}), 0,
	)
	result := s.Scan()
	for _, f := range result.Findings {
		if f.Resource == "AdministratorAccess" {
			if !strings.Contains(f.Detail, arn) {
				t.Errorf("Detail does not contain ARN %q; got %q", arn, f.Detail)
			}
			return
		}
	}
	t.Error("no AdministratorAccess finding found")
}
