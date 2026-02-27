package scanners

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Pringled/agentguard/internal/constants"
	"github.com/Pringled/agentguard/internal/models"
	"github.com/Pringled/agentguard/internal/scanner"
)

// awsHighRiskPolicies is the set of AWS managed policy names that represent high-risk access.
var awsHighRiskPolicies = map[string]bool{
	"AdministratorAccess": true,
	"PowerUserAccess":     true,
	"IAMFullAccess":       true,
}

// awsCallerIdentity is the parsed shape of `aws sts get-caller-identity --output json`.
type awsCallerIdentity struct {
	Arn     string `json:"Arn"`
	Account string `json:"Account"`
}

// awsAttachedPolicies is the parsed shape of `aws iam list-attached-*-policies --output json`.
type awsAttachedPolicies struct {
	AttachedPolicies []struct {
		PolicyName string `json:"PolicyName"`
	} `json:"AttachedPolicies"`
}

// parseARN extracts the identity type and name from an AWS ARN.
// Returns ("root","root") for root ARNs, ("user", name) for IAM users,
// ("role", roleName) for assumed-role ARNs, and ("unknown", arn) otherwise.
func parseARN(arn string) (identityType, name string) {
	if strings.Contains(arn, ":root") {
		return "root", "root"
	}
	if strings.Contains(arn, ":user/") {
		parts := strings.SplitN(arn, ":user/", 2)
		return "user", parts[1]
	}
	if strings.Contains(arn, ":assumed-role/") {
		// ARN format: arn:aws:sts::ACCOUNT:assumed-role/ROLENAME/SESSIONNAME
		parts := strings.SplitN(arn, ":assumed-role/", 2)
		roleParts := strings.SplitN(parts[1], "/", 2)
		return "role", roleParts[0]
	}
	return "unknown", arn
}

// AWSScanner scans AWS IAM for active identity and high-risk attached policies.
// Uses aws CLI subprocess calls. Returns skipped=true if the aws CLI is not
// installed or credentials are not configured.
type AWSScanner struct {
	scanner.Base
	// RunCommandFn can be replaced in tests to mock subprocess calls.
	RunCommandFn func(cmd []string) (stdout, stderr string, rc int)
}

// NewAWSScanner creates a new AWSScanner with default settings.
func NewAWSScanner() *AWSScanner {
	s := &AWSScanner{Base: scanner.NewBase()}
	s.RunCommandFn = s.Base.RunCommand
	return s
}

// Scan runs the AWS scan: identity detection and policy analysis.
// Implements scanner.Scanner.
func (s *AWSScanner) Scan() models.ScanResult {
	// Step 1: Detect identity
	stdout, _, rc := s.RunCommandFn([]string{"aws", "sts", "get-caller-identity", "--output", "json"})
	if rc == constants.RCNotFound {
		return models.ScanResult{ScannerName: "aws", Skipped: true, SkipReason: strPtr("aws CLI not installed")}
	}
	if rc == constants.RCTimeout {
		return models.ScanResult{ScannerName: "aws", Skipped: true, SkipReason: strPtr("aws: get-caller-identity timed out")}
	}
	if rc != 0 {
		return models.ScanResult{ScannerName: "aws", Skipped: true, SkipReason: strPtr("aws: not configured or authenticated")}
	}

	var identity awsCallerIdentity
	if err := json.Unmarshal([]byte(stdout), &identity); err != nil {
		return models.ScanResult{ScannerName: "aws", Skipped: true, SkipReason: strPtr("aws: output parse error")}
	}

	arn := identity.Arn
	account := identity.Account
	if account == "" {
		account = "unknown"
	}
	identityType, name := parseARN(arn)

	// Step 2: Root account is automatically CRITICAL — no IAM call needed
	if identityType == "root" {
		detail := fmt.Sprintf("Account: %s", account)
		return models.ScanResult{
			ScannerName: "aws",
			Findings: []models.Finding{
				{
					Scanner:  "aws",
					Resource: "root",
					Severity: models.SeverityCritical,
					Description: "An AI agent running in this shell has AWS root account access — " +
						"full, unrestricted access to all resources.",
					Detail: &detail,
				},
			},
		}
	}

	return s.scanAttachedPolicies(arn, account, identityType, name)
}

// scanAttachedPolicies fetches and evaluates IAM attached policies for a user or role.
func (s *AWSScanner) scanAttachedPolicies(arn, account, identityType, name string) models.ScanResult {
	var policyCmd []string
	switch identityType {
	case "user":
		policyCmd = []string{"aws", "iam", "list-attached-user-policies", "--user-name", name, "--output", "json"}
	case "role":
		policyCmd = []string{"aws", "iam", "list-attached-role-policies", "--role-name", name, "--output", "json"}
	default:
		return models.ScanResult{ScannerName: "aws", Findings: []models.Finding{}}
	}

	policyStdout, _, policyRC := s.RunCommandFn(policyCmd)
	if policyRC != 0 {
		return models.ScanResult{ScannerName: "aws", Findings: []models.Finding{}}
	}

	var policyData awsAttachedPolicies
	if err := json.Unmarshal([]byte(policyStdout), &policyData); err != nil {
		return models.ScanResult{ScannerName: "aws", Findings: []models.Finding{}}
	}

	var findings []models.Finding
	for _, attached := range policyData.AttachedPolicies {
		policyName := attached.PolicyName
		if !awsHighRiskPolicies[policyName] {
			continue
		}
		detail := fmt.Sprintf("Identity: %s", arn)
		findings = append(findings, models.Finding{
			Scanner:  "aws",
			Resource: policyName,
			Severity: models.SeverityHigh,
			Description: fmt.Sprintf(
				"An AI agent running in this shell has the %s policy attached (AWS account %s).",
				policyName, account),
			Detail: &detail,
		})
	}

	return models.ScanResult{ScannerName: "aws", Findings: findings}
}

// strPtr returns a pointer to the given string (helper for optional string fields).
func strPtr(s string) *string { return &s }
