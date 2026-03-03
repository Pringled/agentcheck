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

// accountOrUnknown returns account if non-empty, otherwise "unknown".
func accountOrUnknown(account string) string {
	if account == "" {
		return "unknown"
	}
	return account
}

// AWSScanner scans AWS IAM for active identity and high-risk attached policies.
// Uses aws CLI subprocess calls. Returns skipped=true if the aws CLI is not
// installed or credentials are not configured and no named profiles are found.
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
//
// The default credential chain is checked first. If it is not configured,
// named profiles are still scanned — users may have only named profiles without
// a default profile set.
func (s *AWSScanner) Scan() models.ScanResult {
	// Resolve home dir once; used for named profile discovery.
	home := s.HomeDir
	if home == "" {
		home, _ = os.UserHomeDir()
	}

	// Step 1: Detect identity via default credential chain.
	stdout, _, rc := s.RunCommandFn([]string{"aws", "sts", "get-caller-identity", "--output", "json"})
	if rc == RCNotFound {
		return skipped("aws", "aws CLI not installed")
	}
	if rc == RCTimeout {
		return skipped("aws", "aws: get-caller-identity timed out")
	}

	var findings []models.Finding

	if rc != 0 {
		// Default chain unauthenticated — still scan named profiles before deciding to skip.
		if home != "" {
			profiles := collectAWSProfiles(home)
			pr := s.scanNamedProfiles(profiles)
			findings = append(findings, pr.findings...)
			if !pr.anyAuthenticated {
				return skipped("aws", "aws: not configured or authenticated")
			}
		} else {
			return skipped("aws", "aws: not configured or authenticated")
		}
		return models.ScanResult{ScannerName: "aws", Findings: findings}
	}

	// Step 2: Parse default identity.
	var identity awsCallerIdentity
	if err := json.Unmarshal([]byte(stdout), &identity); err != nil {
		return skipped("aws", "aws: output parse error")
	}

	arn := identity.Arn
	account := accountOrUnknown(identity.Account)
	identityType, name := ParseARN(arn)

	// Step 3: Root account is automatically CRITICAL; no IAM call needed.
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
		findings = append(findings, s.scanAttachedPolicies(arn, account, identityType, name, "")...)
	}

	// Step 4: Scan additional named profiles.
	if home != "" {
		profiles := collectAWSProfiles(home)
		findings = append(findings, s.scanNamedProfiles(profiles).findings...)
	}

	return models.ScanResult{ScannerName: "aws", Findings: findings}
}

// profileScanResult holds the outcome of scanning one or more named AWS profiles.
type profileScanResult struct {
	findings         []models.Finding
	anyAuthenticated bool // true if at least one profile's sts get-caller-identity succeeded
}

// scanNamedProfiles checks each named AWS profile concurrently for high-risk access.
func (s *AWSScanner) scanNamedProfiles(profiles []string) profileScanResult {
	if len(profiles) == 0 {
		return profileScanResult{}
	}

	results := make([]profileScanResult, len(profiles))

	var wg sync.WaitGroup
	sem := make(chan struct{}, maxConcurrency)
	for i, profile := range profiles {
		wg.Add(1)
		go func(idx int, prof string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = s.scanProfile(prof)
		}(i, profile)
	}
	wg.Wait()

	var out profileScanResult
	for _, r := range results {
		out.findings = append(out.findings, r.findings...)
		if r.anyAuthenticated {
			out.anyAuthenticated = true
		}
	}
	return out
}

// scanProfile checks a single named AWS profile for high-risk access.
func (s *AWSScanner) scanProfile(profile string) profileScanResult {
	stdout, _, rc := s.RunCommandFn([]string{"aws", "sts", "get-caller-identity", "--profile", profile, "--output", "json"})
	if rc != 0 {
		// Profile not usable (no credentials, expired, etc.) — not a finding.
		return profileScanResult{}
	}

	var identity awsCallerIdentity
	if err := json.Unmarshal([]byte(stdout), &identity); err != nil {
		return profileScanResult{}
	}

	arn := identity.Arn
	account := accountOrUnknown(identity.Account)
	identityType, name := ParseARN(arn)

	if identityType == "root" {
		return profileScanResult{
			anyAuthenticated: true,
			findings: []models.Finding{{
				Scanner:  "aws",
				Resource: "root @ profile:" + profile,
				Severity: models.SeverityCritical,
				Description: fmt.Sprintf(
					"An AI agent running in this shell can assume AWS profile %q which has root account access, "+
						"giving full, unrestricted access to all resources.",
					profile),
				Detail: fmt.Sprintf("Account: %s | Profile: %s", account, profile),
			}},
		}
	}

	return profileScanResult{
		anyAuthenticated: true,
		findings:         s.scanAttachedPolicies(arn, account, identityType, name, profile),
	}
}

// scanAttachedPolicies fetches and evaluates IAM attached policies for a user or role.
// profile is the named profile used (empty string for default credential chain).
func (s *AWSScanner) scanAttachedPolicies(arn, account, identityType, name, profile string) []models.Finding {
	var policyCmd []string
	switch identityType {
	case "user":
		policyCmd = []string{"aws", "iam", "list-attached-user-policies", "--user-name", name, "--output", "json"}
	case "role":
		policyCmd = []string{"aws", "iam", "list-attached-role-policies", "--role-name", name, "--output", "json"}
	default:
		return nil
	}
	if profile != "" {
		policyCmd = append(policyCmd, "--profile", profile)
	}

	policyStdout, _, policyRC := s.RunCommandFn(policyCmd)
	if policyRC != 0 {
		return nil
	}

	var policyData awsAttachedPolicies
	if err := json.Unmarshal([]byte(policyStdout), &policyData); err != nil {
		return nil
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

	return findings
}
