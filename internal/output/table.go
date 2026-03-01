// Package output provides formatters that render a RiskReport to different output formats.
package output

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"golang.org/x/sys/unix"

	"github.com/Pringled/agentscan/internal/models"
)

// errWriter wraps an io.Writer and absorbs write errors after the first failure.
// All subsequent writes are no-ops once an error has been captured.
// This lets terminal-output functions ignore per-call errors without sprinkling
// error checks everywhere — callers check ew.err at the end if needed.
type errWriter struct {
	w   io.Writer
	err error
}

func (ew *errWriter) Fprintf(format string, a ...any) {
	if ew.err == nil {
		_, ew.err = fmt.Fprintf(ew.w, format, a...)
	}
}

func (ew *errWriter) Fprintln(a ...any) {
	if ew.err == nil {
		_, ew.err = fmt.Fprintln(ew.w, a...)
	}
}

// Severity colour styles — mirror the Python Rich palette.
var (
	styleUncertain = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))            // grey
	styleLow       = lipgloss.NewStyle().Foreground(lipgloss.Color("2"))            // green
	styleModerate  = lipgloss.NewStyle().Foreground(lipgloss.Color("3"))            // yellow
	styleHigh      = lipgloss.NewStyle().Foreground(lipgloss.Color("1"))            // red
	styleCritical  = lipgloss.NewStyle().Foreground(lipgloss.Color("1")).Bold(true) // bold red
)

// severityStyle returns the lipgloss style for a given severity.
func severityStyle(s models.Severity) lipgloss.Style {
	switch s {
	case models.SeverityUncertain:
		return styleUncertain
	case models.SeverityLow:
		return styleLow
	case models.SeverityModerate:
		return styleModerate
	case models.SeverityHigh:
		return styleHigh
	case models.SeverityCritical:
		return styleCritical
	default:
		return lipgloss.NewStyle()
	}
}

// Column widths match Python Rich's fixed column definitions.
const (
	colScanner  = 20
	colResource = 30
	colSeverity = 10
)

// terminalWidth returns the current terminal width, falling back to 120.
func terminalWidth() int {
	if ws, err := unix.IoctlGetWinsize(int(os.Stdout.Fd()), unix.TIOCGWINSZ); err == nil && ws.Col > 0 { //nolint:gosec // G115: fd is always a small non-negative integer; overflow is impossible
		return int(ws.Col)
	}
	return 120
}

// TableFormatter renders scan results as a colored terminal table with a summary section.
type TableFormatter struct {
	// Out is the writer to render to. Defaults to os.Stdout when nil.
	Out io.Writer
	// Width overrides terminal width detection (used in tests).
	Width int
}

// Render prints the scan report as a terminal table followed by a risk score summary.
func (f TableFormatter) Render(report models.RiskReport) {
	w := f.Out
	if w == nil {
		w = os.Stdout
	}

	width := f.Width
	if width == 0 {
		width = terminalWidth()
	}

	// Collect findings from all non-skipped results.
	var allFindings []models.Finding
	for _, result := range report.ScanResults {
		if !result.Skipped {
			allFindings = append(allFindings, result.Findings...)
		}
	}

	ew := &errWriter{w: w}

	if len(allFindings) == 0 {
		ew.Fprintln(styleLow.Render("No findings — low risk environment"))
	} else {
		renderTable(w, allFindings, width)
	}

	ew.Fprintln()
	renderSummaryPanel(w, report)
}

// renderTable prints findings in the Rich SIMPLE_HEAVY style:
// italic centred title, blank line, bold header, ━━━ rule, space-separated rows
// with word-wrapped description column.
func renderTable(w io.Writer, findings []models.Finding, termWidth int) {
	// Description column fills whatever is left after fixed columns + spacing.
	// spacing: 2 leading spaces + (3 cols × 1 space gap between) = 5 chars inter-col + 1 trailing space
	// Python layout: " " + col + " " + col + " " + col + " " + desc + " "
	// which is: 1 + colScanner + 1 + 1 + colResource + 1 + 1 + colSeverity + 1 + 1 + desc + 1
	fixedWidth := 1 + colScanner + 2 + colResource + 2 + colSeverity + 2 + 1
	descWidth := termWidth - fixedWidth
	if descWidth < 20 {
		descWidth = 20
	}

	titleStyle := lipgloss.NewStyle().Italic(true)
	boldStyle := lipgloss.NewStyle().Bold(true)

	ew := &errWriter{w: w}

	// Title — italic, centred.
	title := titleStyle.Render("agentscan results")
	ew.Fprintln(lipgloss.PlaceHorizontal(termWidth, lipgloss.Center, title))

	// Blank line between title and header (matches Rich).
	ew.Fprintln()

	// Header row — bold, space-separated.
	header := " " +
		boldStyle.Render(padRight("Scanner", colScanner)) + " " +
		boldStyle.Render(padRight("Resource", colResource)) + " " +
		boldStyle.Render(padRight("Severity", colSeverity)) + " " +
		boldStyle.Render("Description") + " "
	ew.Fprintln(header)

	// ━━━ rule spanning full width (with 1-space indent on each side, like Rich).
	rule := " " + strings.Repeat("━", termWidth-2) + " "
	ew.Fprintln(rule)

	// Data rows.
	for _, f := range findings {
		descLines := wordWrap(f.Description, descWidth)
		sevStyled := severityStyle(f.Severity).Render(padRight(string(f.Severity), colSeverity))

		// First line includes all columns.
		firstDesc := ""
		if len(descLines) > 0 {
			firstDesc = descLines[0]
		}
		ew.Fprintf("  %s  %s  %s  %s\n",
			padRight(f.Scanner, colScanner),
			padRight(f.Resource, colResource),
			sevStyled,
			firstDesc,
		)

		// Continuation lines — blank scanner/resource/severity columns.
		indent := strings.Repeat(" ", colScanner+colResource+colSeverity+6)
		for _, dl := range descLines[1:] {
			ew.Fprintf("%s%s\n", indent, dl)
		}
	}

	// Blank trailing line (matches Rich output).
	ew.Fprintln()
}

// renderSummaryPanel prints a Rich-style Panel (rounded border) with the risk scores.
func renderSummaryPanel(w io.Writer, report models.RiskReport) {
	borderStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("8"))

	// Build panel content lines.
	var lines []string
	for _, entry := range []struct {
		label string
		score *models.RiskScore
	}{
		{"Financial       ", report.Financial},
		{"Mutation        ", report.Mutation},
		{"Secret Exposure ", report.SecretExposure},
	} {
		if entry.score == nil {
			lines = append(lines, entry.label+" N/A")
		} else {
			colored := severityStyle(entry.score.Label).Render(
				fmt.Sprintf("[%s]", string(entry.score.Label)),
			)
			lines = append(lines, fmt.Sprintf("%s %.1f / 10  %s", entry.label, entry.score.Score, colored))
		}
	}
	lines = append(lines, "")
	lines = append(lines, recommendation(report))

	// Inner width = longest visible line + 2 spaces padding.
	maxLen := 0
	for _, l := range lines {
		if n := lipgloss.Width(l); n > maxLen {
			maxLen = n
		}
	}
	innerWidth := maxLen + 2

	// Top border: ╭── Risk Summary ──╮
	panelTitle := " Risk Summary "
	dashCount := innerWidth - lipgloss.Width(panelTitle)
	if dashCount < 0 {
		dashCount = 0
	}
	leftDashes := dashCount / 2
	rightDashes := dashCount - leftDashes
	topBorder := borderStyle.Render("╭" + strings.Repeat("─", leftDashes) + panelTitle + strings.Repeat("─", rightDashes) + "╮")
	bottomBorder := borderStyle.Render("╰" + strings.Repeat("─", innerWidth) + "╯")

	ew := &errWriter{w: w}
	ew.Fprintln(topBorder)
	for _, line := range lines {
		visLen := lipgloss.Width(line)
		padding := innerWidth - visLen - 2
		if padding < 0 {
			padding = 0
		}
		ew.Fprintln(borderStyle.Render("│") + " " + line + strings.Repeat(" ", padding) + " " + borderStyle.Render("│"))
	}
	ew.Fprintln(bottomBorder)
}

// recommendation returns a one-line recommendation based on the highest risk score.
func recommendation(report models.RiskReport) string {
	var scores []*models.RiskScore
	if report.Financial != nil {
		scores = append(scores, report.Financial)
	}
	if report.Mutation != nil {
		scores = append(scores, report.Mutation)
	}
	if report.SecretExposure != nil {
		scores = append(scores, report.SecretExposure)
	}
	if len(scores) == 0 {
		return "Environment looks safe for AI agent use."
	}
	highest := scores[0]
	for _, s := range scores[1:] {
		if s.Score > highest.Score {
			highest = s
		}
	}
	switch highest.Label {
	case models.SeverityCritical, models.SeverityHigh:
		return "Action required: reduce privileges before running AI agents."
	case models.SeverityModerate:
		return "Caution: consider reducing cloud or key exposure before agent sessions."
	default:
		return "Environment looks safe for AI agent use."
	}
}

// padRight pads or truncates s to exactly n visible characters.
// If truncation is needed, the last visible character is replaced with '…'.
func padRight(s string, n int) string {
	runes := []rune(s)
	if len(runes) > n {
		return string(runes[:n-1]) + "…"
	}
	if len(runes) == n {
		return s
	}
	return s + strings.Repeat(" ", n-len(runes))
}

// wordWrap breaks s into lines of at most width runes, splitting on spaces.
func wordWrap(s string, width int) []string {
	if width <= 0 || len(s) == 0 {
		return []string{s}
	}
	var lines []string
	words := strings.Fields(s)
	line := ""
	for _, word := range words {
		if line == "" {
			line = word
		} else if len([]rune(line))+1+len([]rune(word)) <= width {
			line += " " + word
		} else {
			lines = append(lines, line)
			line = word
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}
