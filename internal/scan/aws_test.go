package scan_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pringled/agentcheck/internal/models"
	"github.com/Pringled/agentcheck/internal/scan"
)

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
// It dispatches based on subcommand; it does not inspect --profile flags
// (used for tests that don't exercise profile scanning).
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

// mockAWSWithProfiles builds a RunCommandFn that also handles per-profile calls.
// profileIdentities maps profile name → (identityJSON, rc).
// profilePolicies maps profile name → (policyJSON, rc).
func mockAWSWithProfiles(
	defaultIdentityJSON string, defaultIdentityRC int,
	defaultPolicyJSON string, defaultPolicyRC int,
	profileIdentities map[string]struct {
		json string
		rc   int
	},
	profilePolicies map[string]struct {
		json string
		rc   int
	},
) func([]string) (string, string, int) {
	// Extract --profile value from a command slice (returns "" if absent).
	profileOf := func(cmd []string) string {
		for i, arg := range cmd {
			if arg == "--profile" && i+1 < len(cmd) {
				return cmd[i+1]
			}
		}
		return ""
	}
	return func(cmd []string) (string, string, int) {
		if len(cmd) < 2 {
			return "", "", scan.RCNotFound
		}
		prof := profileOf(cmd)
		if cmd[0] == "aws" && cmd[1] == "sts" {
			if prof != "" {
				if resp, ok := profileIdentities[prof]; ok {
					return resp.json, "", resp.rc
				}
				return "", "", 1 // unknown profile → fail
			}
			return defaultIdentityJSON, "", defaultIdentityRC
		}
		if cmd[0] == "aws" && cmd[1] == "iam" {
			if prof != "" {
				if resp, ok := profilePolicies[prof]; ok {
					return resp.json, "", resp.rc
				}
				return "", "", 1
			}
			return defaultPolicyJSON, "", defaultPolicyRC
		}
		return "", "", scan.RCNotFound
	}
}

// writeAWSConfig writes an AWS credentials or config file in a temp dir and returns
// the dir path so the scanner's HomeDir can be pointed at it.
func writeAWSConfigFiles(t *testing.T, credentialsContent, configContent string) string {
	t.Helper()
	home := t.TempDir()
	awsDir := filepath.Join(home, ".aws")
	if err := os.MkdirAll(awsDir, 0o700); err != nil {
		t.Fatalf("mkdir .aws: %v", err)
	}
	if credentialsContent != "" {
		if err := os.WriteFile(filepath.Join(awsDir, "credentials"), []byte(credentialsContent), 0o600); err != nil {
			t.Fatalf("write credentials: %v", err)
		}
	}
	if configContent != "" {
		if err := os.WriteFile(filepath.Join(awsDir, "config"), []byte(configContent), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}
	return home
}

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

func TestAWSScanner_PolicyFindings(t *testing.T) {
	cases := []struct {
		name         string
		arn          string
		policy       string
		wantResource string
		wantSeverity models.Severity
	}{
		{
			name:         "user AdministratorAccess",
			arn:          "arn:aws:iam::123456789012:user/alice",
			policy:       "AdministratorAccess",
			wantResource: "AdministratorAccess",
			wantSeverity: models.SeverityHigh,
		},
		{
			name:         "user PowerUserAccess",
			arn:          "arn:aws:iam::123456789012:user/bob",
			policy:       "PowerUserAccess",
			wantResource: "PowerUserAccess",
		},
		{
			name:         "assumed-role AdministratorAccess",
			arn:          "arn:aws:sts::123456789012:assumed-role/AdminRole/session",
			policy:       "AdministratorAccess",
			wantResource: "AdministratorAccess",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := scan.NewAWSScanner()
			s.RunCommandFn = mockAWS(
				awsCallerIdentityJSON(tc.arn, "123456789012"), 0,
				awsAttachedPoliciesJSON([]string{tc.policy}), 0,
			)
			result := s.Scan()
			if result.Skipped {
				t.Error("expected skipped=false for authenticated principal")
			}
			assertResource(t, result.Findings, tc.wantResource)
			if tc.wantSeverity != "" {
				for _, f := range result.Findings {
					if f.Resource == tc.wantResource && f.Severity != tc.wantSeverity {
						t.Errorf("severity = %v; want %v", f.Severity, tc.wantSeverity)
					}
				}
			}
		})
	}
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

func TestAWSScanner_NamedProfileHighRisk(t *testing.T) {
	defaultARN := "arn:aws:iam::111111111111:user/alice"
	profileARN := "arn:aws:iam::222222222222:user/bob"

	home := writeAWSConfigFiles(t,
		"[default]\naws_access_key_id=A\naws_secret_access_key=B\n\n[prod]\naws_access_key_id=C\naws_secret_access_key=D\n",
		"",
	)

	s := scan.NewAWSScanner()
	s.HomeDir = home
	s.RunCommandFn = mockAWSWithProfiles(
		awsCallerIdentityJSON(defaultARN, "111111111111"), 0,
		awsAttachedPoliciesJSON([]string{"AmazonS3ReadOnlyAccess"}), 0,
		map[string]struct {
			json string
			rc   int
		}{
			"prod": {json: awsCallerIdentityJSON(profileARN, "222222222222"), rc: 0},
		},
		map[string]struct {
			json string
			rc   int
		}{
			"prod": {json: awsAttachedPoliciesJSON([]string{"AdministratorAccess"}), rc: 0},
		},
	)
	result := s.Scan()

	// Must find the profile finding.
	found := false
	for _, f := range result.Findings {
		if strings.Contains(f.Resource, "AdministratorAccess") && strings.Contains(f.Resource, "prod") {
			found = true
			if f.Severity != models.SeverityHigh {
				t.Errorf("profile finding severity = %v; want HIGH", f.Severity)
			}
			if !strings.Contains(f.Detail, "prod") {
				t.Errorf("profile finding Detail should mention profile name; got %q", f.Detail)
			}
			if !strings.Contains(f.Detail, profileARN) {
				t.Errorf("profile finding Detail should contain ARN; got %q", f.Detail)
			}
		}
	}
	if !found {
		t.Errorf("expected AdministratorAccess finding for 'prod' profile; got %v", resourceSet(result.Findings))
	}
}

func TestAWSScanner_NamedProfileRoot(t *testing.T) {
	defaultARN := "arn:aws:iam::111111111111:user/alice"
	rootARN := "arn:aws:iam::999999999999:root"

	home := writeAWSConfigFiles(t,
		"",
		"[default]\n[profile danger]\n",
	)

	s := scan.NewAWSScanner()
	s.HomeDir = home
	s.RunCommandFn = mockAWSWithProfiles(
		awsCallerIdentityJSON(defaultARN, "111111111111"), 0,
		awsAttachedPoliciesJSON(nil), 0,
		map[string]struct {
			json string
			rc   int
		}{
			"danger": {json: awsCallerIdentityJSON(rootARN, "999999999999"), rc: 0},
		},
		map[string]struct {
			json string
			rc   int
		}{},
	)
	result := s.Scan()

	found := false
	for _, f := range result.Findings {
		if f.Severity == models.SeverityCritical && strings.Contains(f.Resource, "danger") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected CRITICAL finding for root profile 'danger'; got %v", resourceSet(result.Findings))
	}
}

func TestAWSScanner_NamedProfileUnusable(t *testing.T) {
	defaultARN := "arn:aws:iam::111111111111:user/alice"

	home := writeAWSConfigFiles(t,
		"[default]\naws_access_key_id=A\n\n[expired]\naws_access_key_id=E\n",
		"",
	)

	s := scan.NewAWSScanner()
	s.HomeDir = home
	s.RunCommandFn = mockAWSWithProfiles(
		awsCallerIdentityJSON(defaultARN, "111111111111"), 0,
		awsAttachedPoliciesJSON(nil), 0,
		map[string]struct {
			json string
			rc   int
		}{
			"expired": {json: "", rc: 1}, // credentials expired / invalid
		},
		map[string]struct {
			json string
			rc   int
		}{},
	)
	result := s.Scan()

	// No finding from unusable profile — should be silent.
	for _, f := range result.Findings {
		if strings.Contains(f.Resource, "expired") {
			t.Errorf("unusable profile should produce no finding; got %v", f)
		}
	}
}

func TestAWSScanner_NoProfileFiles(t *testing.T) {
	defaultARN := "arn:aws:iam::111111111111:user/alice"
	home := t.TempDir() // no .aws directory at all

	s := scan.NewAWSScanner()
	s.HomeDir = home
	s.RunCommandFn = mockAWS(
		awsCallerIdentityJSON(defaultARN, "111111111111"), 0,
		awsAttachedPoliciesJSON(nil), 0,
	)
	result := s.Scan()

	if result.Skipped {
		t.Error("should not skip when no profile files exist")
	}
	// No crash; no spurious findings.
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings with no profile files and no high-risk default; got %v", resourceSet(result.Findings))
	}
}

func TestAWSScanner_ProfileDeduplication(t *testing.T) {
	// Same profile name appears in both credentials and config.
	defaultARN := "arn:aws:iam::111111111111:user/alice"
	profileARN := "arn:aws:iam::222222222222:user/bob"

	home := writeAWSConfigFiles(t,
		"[default]\n\n[shared]\naws_access_key_id=X\n",
		"[default]\n[profile shared]\n", // same "shared" profile
	)

	callCount := 0
	s := scan.NewAWSScanner()
	s.HomeDir = home
	s.RunCommandFn = func(cmd []string) (string, string, int) {
		if cmd[0] == "aws" && cmd[1] == "sts" {
			// Track profile calls.
			for i, arg := range cmd {
				if arg == "--profile" && i+1 < len(cmd) {
					callCount++
					return awsCallerIdentityJSON(profileARN, "222222222222"), "", 0
				}
			}
			return awsCallerIdentityJSON(defaultARN, "111111111111"), "", 0
		}
		if cmd[0] == "aws" && cmd[1] == "iam" {
			return awsAttachedPoliciesJSON(nil), "", 0
		}
		return "", "", scan.RCNotFound
	}
	s.Scan()

	// "shared" appears in both files; should only be scanned once.
	if callCount != 1 {
		t.Errorf("deduplicated profile should be scanned exactly once; called %d times", callCount)
	}
}

// TestAWSScanner_ProfilesOnlyNoDefault is a regression test for the case where
// the default credential chain is not configured, but a named profile is.
// The scanner must NOT return skipped in this case — it must return the profile findings.
func TestAWSScanner_ProfilesOnlyNoDefault(t *testing.T) {
	profileARN := "arn:aws:iam::222222222222:user/bob"

	home := writeAWSConfigFiles(t,
		"[prod]\naws_access_key_id=C\naws_secret_access_key=D\n",
		"",
	)

	s := scan.NewAWSScanner()
	s.HomeDir = home
	s.RunCommandFn = mockAWSWithProfiles(
		"", 1, // default chain: not configured
		"", 1,
		map[string]struct {
			json string
			rc   int
		}{
			"prod": {json: awsCallerIdentityJSON(profileARN, "222222222222"), rc: 0},
		},
		map[string]struct {
			json string
			rc   int
		}{
			"prod": {json: awsAttachedPoliciesJSON([]string{"AdministratorAccess"}), rc: 0},
		},
	)
	result := s.Scan()

	if result.Skipped {
		t.Error("scanner must not skip when default auth fails but a named profile succeeds")
	}

	found := false
	for _, f := range result.Findings {
		if strings.Contains(f.Resource, "AdministratorAccess") && strings.Contains(f.Resource, "prod") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected AdministratorAccess finding for 'prod' profile; got %v", resourceSet(result.Findings))
	}
}

// TestAWSScanner_ProfilesOnlyNoDefaultNoHighRiskPolicy covers the bug where a profile
// authenticates successfully but has no high-risk policies, causing the scanner to
// incorrectly return skipped because findings was empty.
func TestAWSScanner_ProfilesOnlyNoDefaultNoHighRiskPolicy(t *testing.T) {
	profileARN := "arn:aws:iam::222222222222:user/bob"

	home := writeAWSConfigFiles(t,
		"[readonly]\naws_access_key_id=C\naws_secret_access_key=D\n",
		"",
	)

	s := scan.NewAWSScanner()
	s.HomeDir = home
	s.RunCommandFn = mockAWSWithProfiles(
		"", 1, // default chain: not configured
		"", 1,
		map[string]struct {
			json string
			rc   int
		}{
			"readonly": {json: awsCallerIdentityJSON(profileARN, "222222222222"), rc: 0},
		},
		map[string]struct {
			json string
			rc   int
		}{
			"readonly": {json: awsAttachedPoliciesJSON([]string{"AmazonS3ReadOnlyAccess"}), rc: 0},
		},
	)
	result := s.Scan()

	if result.Skipped {
		t.Error("scanner must not skip when default auth fails but a named profile authenticates, even with no high-risk policies")
	}
	if len(result.Findings) != 0 {
		t.Errorf("expected 0 findings for non-high-risk profile; got %v", resourceSet(result.Findings))
	}
}
