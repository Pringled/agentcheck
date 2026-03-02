package scan

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/Pringled/agentcheck/internal/models"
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

// ParseARN extracts the identity type and name from an AWS ARN.
// Returns ("root","root") for root ARNs, ("user", name) for IAM users,
// ("role", roleName) for assumed-role ARNs, and ("unknown", arn) otherwise.
func ParseARN(arn string) (identityType, name string) {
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

// parseAWSProfiles reads named profiles from an AWS INI-style config file.
// credentialsFile=true: sections named [name] are profile names (skip "default").
// credentialsFile=false: sections named [profile name] are profile names (skip [default]).
func parseAWSProfiles(path string, credentialsFile bool) []string {
	f, err := os.Open(path) //nolint:gosec // path is constructed from trusted home dir + fixed filename
	if err != nil {
		return nil
	}
	defer f.Close() //nolint:errcheck // read-only close; error is inconsequential

	var profiles []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if len(line) < 3 || line[0] != '[' || line[len(line)-1] != ']' {
			continue
		}
		section := line[1 : len(line)-1]
		if credentialsFile {
			// credentials file: [profile-name], skip [default]
			if section != "default" {
				profiles = append(profiles, section)
			}
		} else {
			// config file: [profile profile-name], skip [default]
			if strings.HasPrefix(section, "profile ") {
				profiles = append(profiles, strings.TrimPrefix(section, "profile "))
			}
		}
	}
	return profiles
}

// collectAWSProfiles returns the deduplicated set of named AWS profiles from
// ~/.aws/credentials and ~/.aws/config. "default" is never included (it is
// already covered by the main Scan() credential-chain check).
func collectAWSProfiles(home string) []string {
	seen := make(map[string]bool)
	var profiles []string
	for _, entry := range []struct {
		path            string
		credentialsFile bool
	}{
		{home + "/.aws/credentials", true},
		{home + "/.aws/config", false},
	} {
		for _, p := range parseAWSProfiles(entry.path, entry.credentialsFile) {
			if !seen[p] {
				seen[p] = true
				profiles = append(profiles, p)
			}
		}
	}
	return profiles
}

// AWSScanner scans AWS IAM for active identity and high-risk attached policies.
// Uses aws CLI subprocess calls. Returns skipped=true if the aws CLI is not
// installed or credentials are not configured.
type AWSScanner struct {
	Base
	// RunCommandFn can be replaced in tests to mock subprocess calls.
	RunCommandFn func(cmd []string) (stdout, stderr string, rc int)
	// HomeDir overrides the home directory used to locate ~/.aws files (used in tests).
	HomeDir string
}

// NewAWSScanner creates a new AWSScanner with default settings.
func NewAWSScanner() *AWSScanner {
	s := &AWSScanner{Base: NewBase()}
	s.RunCommandFn = s.RunCommand
	return s
}

// Name returns the canonical scanner ID.
func (s *AWSScanner) Name() string { return "aws" }

// Scan runs the AWS scan: identity detection and policy analysis for the default
// credential chain, plus any additional named profiles in ~/.aws/credentials and
// ~/.aws/config. Implements Scanner.
func (s *AWSScanner) Scan() models.ScanResult {
	// Step 1: Detect identity via default credential chain.
	stdout, _, rc := s.RunCommandFn([]string{"aws", "sts", "get-caller-identity", "--output", "json"})
	if rc == RCNotFound {
		return skipped("aws", "aws CLI not installed")
	}
	if rc == RCTimeout {
		return skipped("aws", "aws: get-caller-identity timed out")
	}
	if rc != 0 {
		return skipped("aws", "aws: not configured or authenticated")
	}

	var identity awsCallerIdentity
	if err := json.Unmarshal([]byte(stdout), &identity); err != nil {
		return skipped("aws", "aws: output parse error")
	}

	arn := identity.Arn
	account := identity.Account
	if account == "" {
		account = "unknown"
	}
	identityType, name := ParseARN(arn)

	var findings []models.Finding

	// Step 2: Root account is automatically CRITICAL; no IAM call needed.
	if identityType == "root" {
		findings = append(findings, models.Finding{
			Scanner:  "aws",
			Resource: "root",
			Severity: models.SeverityCritical,
			Description: "An AI agent running in this shell has AWS root account access, " +
				"giving full, unrestricted access to all resources.",
			Detail: fmt.Sprintf("Account: %s", account),
		})
	} else {
		defaultResult := s.scanAttachedPolicies(arn, account, identityType, name, "")
		findings = append(findings, defaultResult.Findings...)
	}

	// Step 3: Scan additional named profiles.
	home := s.HomeDir
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home != "" {
		profiles := collectAWSProfiles(home)
		findings = append(findings, s.scanNamedProfiles(profiles)...)
	}

	return models.ScanResult{ScannerName: "aws", Findings: findings}
}

// scanNamedProfiles checks each named AWS profile concurrently for high-risk access.
func (s *AWSScanner) scanNamedProfiles(profiles []string) []models.Finding {
	if len(profiles) == 0 {
		return nil
	}

	type result struct {
		findings []models.Finding
	}
	results := make([]result, len(profiles))

	var wg sync.WaitGroup
	for i, profile := range profiles {
		wg.Add(1)
		go func(idx int, prof string) {
			defer wg.Done()
			results[idx].findings = s.scanProfile(prof)
		}(i, profile)
	}
	wg.Wait()

	var findings []models.Finding
	for _, r := range results {
		findings = append(findings, r.findings...)
	}
	return findings
}

// scanProfile checks a single named AWS profile for high-risk access.
func (s *AWSScanner) scanProfile(profile string) []models.Finding {
	stdout, _, rc := s.RunCommandFn([]string{"aws", "sts", "get-caller-identity", "--profile", profile, "--output", "json"})
	if rc != 0 {
		// Profile not usable (no credentials, expired, etc.) — not a finding.
		return nil
	}

	var identity awsCallerIdentity
	if err := json.Unmarshal([]byte(stdout), &identity); err != nil {
		return nil
	}

	arn := identity.Arn
	account := identity.Account
	if account == "" {
		account = "unknown"
	}
	identityType, name := ParseARN(arn)

	if identityType == "root" {
		return []models.Finding{{
			Scanner:  "aws",
			Resource: "root @ profile:" + profile,
			Severity: models.SeverityCritical,
			Description: fmt.Sprintf(
				"An AI agent running in this shell can assume AWS profile %q which has root account access, "+
					"giving full, unrestricted access to all resources.",
				profile),
			Detail: fmt.Sprintf("Account: %s | Profile: %s", account, profile),
		}}
	}

	result := s.scanAttachedPolicies(arn, account, identityType, name, profile)
	return result.Findings
}

// scanAttachedPolicies fetches and evaluates IAM attached policies for a user or role.
// profile is the named profile used (empty string for default credential chain).
func (s *AWSScanner) scanAttachedPolicies(arn, account, identityType, name, profile string) models.ScanResult {
	var policyCmd []string
	switch identityType {
	case "user":
		policyCmd = []string{"aws", "iam", "list-attached-user-policies", "--user-name", name, "--output", "json"}
	case "role":
		policyCmd = []string{"aws", "iam", "list-attached-role-policies", "--role-name", name, "--output", "json"}
	default:
		return models.ScanResult{ScannerName: "aws", Findings: []models.Finding{}}
	}
	if profile != "" {
		policyCmd = append(policyCmd, "--profile", profile)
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
		resource := policyName
		description := fmt.Sprintf(
			"An AI agent running in this shell has the %s policy attached (AWS account %s).",
			policyName, account)
		detail := fmt.Sprintf("Identity: %s", arn)
		if profile != "" {
			resource = policyName + " @ profile:" + profile
			description = fmt.Sprintf(
				"An AI agent running in this shell can assume AWS profile %q which has the %s policy attached (AWS account %s).",
				profile, policyName, account)
			detail = fmt.Sprintf("Identity: %s | Profile: %s", arn, profile)
		}
		findings = append(findings, models.Finding{
			Scanner:     "aws",
			Resource:    resource,
			Severity:    models.SeverityHigh,
			Description: description,
			Detail:      detail,
		})
	}

	return models.ScanResult{ScannerName: "aws", Findings: findings}
}
