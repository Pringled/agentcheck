package output

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Pringled/agentcheck/internal/models"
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

	sb.WriteString("# agentcheck report\n\n")

	// Summary section.
	s := report.Summary
	sb.WriteString("## Summary\n\n")
	fmt.Fprintf(&sb, "| Severity | Count |\n")
	fmt.Fprintf(&sb, "|----------|-------|\n")
	fmt.Fprintf(&sb, "| Critical | %d |\n", s.Critical)
	fmt.Fprintf(&sb, "| High | %d |\n", s.High)
	fmt.Fprintf(&sb, "| Moderate | %d |\n", s.Moderate)
	fmt.Fprintf(&sb, "| Low | %d |\n", s.Low)
	if s.Uncertain > 0 {
		fmt.Fprintf(&sb, "| Uncertain | %d |\n", s.Uncertain)
	}
	sb.WriteString("\n")
	fmt.Fprintf(&sb, "**%d confirmed findings** · %d scanners run", s.ConfirmedTotal, s.ScannersTotal-s.ScannersSkipped)
	if s.ScannersSkipped > 0 {
		fmt.Fprintf(&sb, " · %d skipped", s.ScannersSkipped)
	}
	sb.WriteString("\n\n")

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

	// Skipped scanners section, only if any were skipped.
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

// mdEscape escapes pipe characters so they don't break Markdown tables.
func mdEscape(s string) string {
	return strings.ReplaceAll(s, "|", `\|`)
}
