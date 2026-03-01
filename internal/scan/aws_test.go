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

func TestParseARN(t *testing.T) {
	cases := []struct {
		arn      string
		wantType string
		wantName string
	}{
		{"arn:aws:iam::123456789012:root", "root", "root"},
		{"arn:aws:iam::123456789012:user/alice", "user", "alice"},
		{"arn:aws:sts::123456789012:assumed-role/MyRole/session", "role", "MyRole"},
		{"arn:aws:ec2::123456789012:instance/i-123", "unknown", "arn:aws:ec2::123456789012:instance/i-123"},
	}
	for _, tc := range cases {
		idType, name := scan.ParseARN(tc.arn)
		if idType != tc.wantType || name != tc.wantName {
			t.Errorf("ParseARN(%q) = (%q, %q); want (%q, %q)", tc.arn, idType, name, tc.wantType, tc.wantName)
		}
	}
}

// ---------------------------------------------------------------------------
// AWSScanner — skip conditions
// ---------------------------------------------------------------------------

func TestAWSScanner_SkipConditions(t *testing.T) {
	cases := []struct {
		name   string
		stdout string
		stderr string
		rc     int
	}{
		{"not installed", "", "", scan.RCNotFound},
		{"timeout", "", "", scan.RCTimeout},
		{"not configured", "", "Unable to locate credentials", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := scan.NewAWSScanner()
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
