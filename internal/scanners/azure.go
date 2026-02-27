package scanners

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Pringled/agentguard-go/internal/constants"
	"github.com/Pringled/agentguard-go/internal/models"
	"github.com/Pringled/agentguard-go/internal/scanner"
)

// azureHighRiskRoles is the set of Azure RBAC role names that represent high-risk access.
var azureHighRiskRoles = map[string]bool{
	"Owner":       true,
	"Contributor": true,
}

// azureAccount is the parsed shape of `az account show --output json`.
type azureAccount struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	User struct {
		Name string `json:"name"`
	} `json:"user"`
}

// azureRoleAssignment is one entry from `az role assignment list --output json`.
type azureRoleAssignment struct {
	RoleDefinitionName string `json:"roleDefinitionName"`
	Scope              string `json:"scope"`
	PrincipalName      string `json:"principalName"`
}

// AzureScanner scans Azure RBAC for active subscription and high-risk role assignments.
// Uses az CLI subprocess calls. Returns skipped=true if the az CLI is not installed
// or the user is not logged in.
type AzureScanner struct {
	scanner.Base
	// RunCommandFn can be replaced in tests to mock subprocess calls.
	RunCommandFn func(cmd []string) (stdout, stderr string, rc int)
}

// NewAzureScanner creates a new AzureScanner with default settings.
func NewAzureScanner() *AzureScanner {
	s := &AzureScanner{Base: scanner.NewBase()}
	s.RunCommandFn = s.Base.RunCommand
	return s
}

// Scan runs the Azure scan: subscription detection and role assignment analysis.
// Implements scanner.Scanner.
func (s *AzureScanner) Scan() models.ScanResult {
	// Step 1: Detect active subscription
	stdout, _, rc := s.RunCommandFn([]string{"az", "account", "show", "--output", "json"})
	if rc == constants.RCNotFound {
		return models.ScanResult{ScannerName: "azure", Skipped: true, SkipReason: strPtr("az CLI not installed")}
	}
	if rc == constants.RCTimeout {
		return models.ScanResult{ScannerName: "azure", Skipped: true, SkipReason: strPtr("az: account show timed out")}
	}
	if rc != 0 {
		return models.ScanResult{ScannerName: "azure", Skipped: true, SkipReason: strPtr("az: not logged in")}
	}

	var account azureAccount
	if err := json.Unmarshal([]byte(stdout), &account); err != nil {
		return models.ScanResult{ScannerName: "azure", Skipped: true, SkipReason: strPtr("az: output parse error")}
	}

	subscriptionID := account.ID
	if subscriptionID == "" {
		subscriptionID = "unknown"
	}
	subscriptionName := account.Name
	if subscriptionName == "" {
		subscriptionName = "unknown"
	}

	// If the signed-in user identity cannot be determined we must NOT enumerate
	// all role assignments — doing so would produce false positives for every
	// Owner/Contributor in the subscription.
	signedInUser := account.User.Name
	if signedInUser == "" {
		detail := "'user.name' was absent from az account show output."
		return models.ScanResult{
			ScannerName: "azure",
			Findings: []models.Finding{
				{
					Scanner:  "azure",
					Resource: subscriptionID,
					Severity: models.SeverityLow,
					Description: fmt.Sprintf(
						"An AI agent running in this shell is authenticated to Azure subscription "+
							"'%s' but the signed-in identity could not be determined. "+
							"Role assignment scoping was skipped to avoid false positives.",
						subscriptionName),
					Detail: &detail,
				},
			},
		}
	}

	// Step 2: Resolve object ID for precise server-side scoping.
	// This catches group-inherited role assignments that principalName matching misses.
	objectID := s.getSignedInObjectID()

	// Step 3: List and analyse role assignments for the signed-in user.
	findings := s.analyseRoleAssignments(signedInUser, subscriptionID, subscriptionName, objectID)
	return models.ScanResult{ScannerName: "azure", Findings: findings}
}

// getSignedInObjectID resolves the object ID of the signed-in user via
// `az ad signed-in-user show`. Only works for human (interactive) sessions.
// Returns an empty string if the command fails (service principal, managed identity).
func (s *AzureScanner) getSignedInObjectID() string {
	stdout, _, rc := s.RunCommandFn([]string{"az", "ad", "signed-in-user", "show", "--query", "id", "--output", "tsv"})
	if rc != 0 {
		return ""
	}
	return strings.TrimSpace(stdout)
}

// analyseRoleAssignments fetches and filters role assignments for the signed-in user.
//
// When objectID is non-empty, passes --assignee-object-id so the Azure API returns
// direct AND group-inherited assignments scoped to this exact principal.
// When objectID is empty, falls back to client-side principalName filtering and
// appends a LOW uncertainty finding so the caller is aware that group-inherited
// assignments could not be verified.
func (s *AzureScanner) analyseRoleAssignments(signedInUser, subscriptionID, subscriptionName, objectID string) []models.Finding {
	var cmd []string
	if objectID != "" {
		cmd = []string{"az", "role", "assignment", "list", "--assignee-object-id", objectID, "--output", "json"}
	} else {
		cmd = []string{"az", "role", "assignment", "list", "--output", "json"}
	}

	rolesStdout, _, rolesRC := s.RunCommandFn(cmd)
	if rolesRC != 0 {
		detail := "Insufficient permissions to read role assignments (Microsoft.Authorization/roleAssignments/read)."
		return []models.Finding{
			{
				Scanner:  "azure",
				Resource: subscriptionID,
				Severity: models.SeverityLow,
				Description: fmt.Sprintf(
					"An AI agent running in this shell is authenticated to Azure subscription "+
						"'%s' but role assignments could not be listed.",
					subscriptionName),
				Detail: &detail,
			},
		}
	}

	var assignments []azureRoleAssignment
	if err := json.Unmarshal([]byte(rolesStdout), &assignments); err != nil {
		return nil
	}

	var findings []models.Finding

	if objectID == "" {
		// Server-side scoping unavailable — filter client-side and warn.
		detail := "az ad signed-in-user show failed; falling back to principalName matching."
		findings = append(findings, models.Finding{
			Scanner:  "azure",
			Resource: subscriptionID,
			Severity: models.SeverityLow,
			Description: fmt.Sprintf(
				"An AI agent running in this shell is authenticated to Azure subscription "+
					"'%s'. Group-inherited role assignments could not be verified "+
					"because the signed-in object ID could not be resolved (e.g. service principal "+
					"or restricted tenant). Direct assignments are shown; group membership is not checked.",
				subscriptionName),
			Detail: &detail,
		})
	}

	for _, assignment := range assignments {
		roleName := assignment.RoleDefinitionName
		if !azureHighRiskRoles[roleName] {
			continue
		}
		scope := assignment.Scope
		if scope == "" {
			scope = "unknown"
		}
		principalName := assignment.PrincipalName

		if objectID == "" {
			// Fallback path: client-side filter — only flag if name matches.
			if !strings.EqualFold(principalName, signedInUser) {
				continue
			}
		}

		detail := fmt.Sprintf("Principal: %s | Scope: %s", principalName, scope)
		findings = append(findings, models.Finding{
			Scanner:  "azure",
			Resource: roleName,
			Severity: models.SeverityHigh,
			Description: fmt.Sprintf(
				"An AI agent running in this shell has the %s role on Azure subscription '%s' (%s).",
				roleName, subscriptionName, subscriptionID),
			Detail: &detail,
		})
	}

	return findings
}
