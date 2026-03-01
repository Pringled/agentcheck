package output

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Pringled/agentscan/internal/models"
)

// MarkdownFormatter renders scan results as GitHub-flavored Markdown.
type MarkdownFormatter struct {
	// Out is the writer to render to. Defaults to os.Stdout when nil.
	Out io.Writer
}

// Render writes the scan report as Markdown to the configured writer.
func (f MarkdownFormatter) Render(report models.RiskReport) {
	w := f.Out
	if w == nil {
		w = os.Stdout
	}

	var sb strings.Builder

	sb.WriteString("# agentscan report\n\n")

	// Risk Scores section.
	sb.WriteString("## Risk Scores\n\n")
	sb.WriteString("| Dimension | Score | Level |\n")
	sb.WriteString("|-----------|-------|-------|\n")
	sb.WriteString(markdownScoreRow("Financial", report.Financial))
	sb.WriteString(markdownScoreRow("Mutation", report.Mutation))
	sb.WriteString(markdownScoreRow("Secret Exposure", report.SecretExposure))
	sb.WriteString("\n")

	// Findings section.
	sb.WriteString("## Findings\n\n")
	var activeResults []models.ScanResult
	for _, r := range report.ScanResults {
		if !r.Skipped && len(r.Findings) > 0 {
			activeResults = append(activeResults, r)
		}
	}
	if len(activeResults) > 0 {
		sb.WriteString("| Scanner | Resource | Severity | Description |\n")
		sb.WriteString("|---------|----------|----------|-------------|\n")
		for _, result := range activeResults {
			for _, finding := range result.Findings {
				scanner := mdEscape(finding.Scanner)
				resource := mdEscape(finding.Resource)
				severity := string(finding.Severity)
				description := mdEscape(finding.Description)
				fmt.Fprintf(&sb, "| %s | %s | %s | %s |\n", scanner, resource, severity, description)
			}
		}
	} else {
		sb.WriteString("*No findings*\n")
	}
	sb.WriteString("\n")

	// Skipped scanners section — only if any were skipped.
	var skipped []models.ScanResult
	for _, r := range report.ScanResults {
		if r.Skipped {
			skipped = append(skipped, r)
		}
	}
	if len(skipped) > 0 {
		sb.WriteString("## Skipped Scanners\n\n")
		for _, r := range skipped {
			reason := "unknown"
			if r.SkipReason != nil {
				reason = *r.SkipReason
			}
			fmt.Fprintf(&sb, "- %s: %s\n", r.ScannerName, reason)
		}
		sb.WriteString("\n")
	}

	fmt.Fprint(w, sb.String()) //nolint:errcheck // stdout write failure is unrecoverable
}

// markdownScoreRow returns a single Markdown table row for a risk score.
func markdownScoreRow(dimension string, score *models.RiskScore) string {
	if score == nil {
		return fmt.Sprintf("| %s | N/A | N/A |\n", dimension)
	}
	return fmt.Sprintf("| %s | %.1f / 10 | %s |\n", dimension, score.Score, string(score.Label))
}

// mdEscape escapes pipe characters so they don't break Markdown tables.
func mdEscape(s string) string {
	return strings.ReplaceAll(s, "|", `\|`)
}
