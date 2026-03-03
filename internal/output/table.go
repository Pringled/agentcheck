// Package output provides formatters that render a RiskReport to different output formats.
package output

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"golang.org/x/sys/unix"

	"github.com/Pringled/agentcheck/internal/models"
)

// errWriter wraps an io.Writer and absorbs write errors after the first failure.
// All subsequent writes are no-ops once an error has been captured.
// This lets terminal-output functions ignore per-call errors without sprinkling
// error checks everywhere; callers check ew.err at the end if needed.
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

// Severity colour styles.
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

// Column widths for the fixed-width scanner, resource, and severity columns.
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

// Render prints the scan report as a terminal table followed by a summary panel.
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
		ew.Fprintln(styleLow.Render("No findings; low risk environment"))
	} else {
		renderTable(w, allFindings, width)
	}

	ew.Fprintln()
	renderSummaryPanel(w, report.Summary, report.ScanResults)
}

// renderTable prints findings as an italic centred title, blank line, bold header,
// ━━━ rule, and space-separated rows with a word-wrapped description column.
func renderTable(w io.Writer, findings []models.Finding, termWidth int) {
	// Description column fills whatever is left after fixed columns + spacing.
	// Layout: " " + col + " " + col + " " + col + " " + desc + " "
	// which is: 1 + colScanner + 1 + 1 + colResource + 1 + 1 + colSeverity + 1 + 1 + desc + 1
	fixedWidth := 1 + colScanner + 2 + colResource + 2 + colSeverity + 2 + 1
	descWidth := termWidth - fixedWidth
	if descWidth < 20 {
		descWidth = 20
	}

	titleStyle := lipgloss.NewStyle().Italic(true)
	boldStyle := lipgloss.NewStyle().Bold(true)

	ew := &errWriter{w: w}

	// Title: italic, centred.
	title := titleStyle.Render("agentcheck results")
	ew.Fprintln(lipgloss.PlaceHorizontal(termWidth, lipgloss.Center, title))

	// Blank line between title and header.
	ew.Fprintln()

	// Header row: bold, space-separated.
	header := " " +
		boldStyle.Render(padRight("Scanner", colScanner)) + " " +
		boldStyle.Render(padRight("Resource", colResource)) + " " +
		boldStyle.Render(padRight("Severity", colSeverity)) + " " +
		boldStyle.Render("Description") + " "
	ew.Fprintln(header)

	// ━━━ rule spanning full width (1-space indent on each side).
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

		// Continuation lines: blank scanner/resource/severity columns.
		indent := strings.Repeat(" ", colScanner+colResource+colSeverity+6)
		for _, dl := range descLines[1:] {
			ew.Fprintf("%s%s\n", indent, dl)
		}
	}

	// Blank trailing line.
	ew.Fprintln()
}

// renderSummaryPanel prints a panel with severity counts and scanner coverage.
func renderSummaryPanel(w io.Writer, s models.Summary, results []models.ScanResult) {
	borderStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("8"))

	// Severity count line: only show non-zero counts, coloured by severity.
	var countParts []string
	if s.Critical > 0 {
		countParts = append(countParts, styleCritical.Render(fmt.Sprintf("%d critical", s.Critical)))
	}
	if s.High > 0 {
		countParts = append(countParts, styleHigh.Render(fmt.Sprintf("%d high", s.High)))
	}
	if s.Moderate > 0 {
		countParts = append(countParts, styleModerate.Render(fmt.Sprintf("%d moderate", s.Moderate)))
	}
	if s.Low > 0 {
		countParts = append(countParts, styleLow.Render(fmt.Sprintf("%d low", s.Low)))
	}
	if s.Uncertain > 0 {
		countParts = append(countParts, styleUncertain.Render(fmt.Sprintf("%d uncertain", s.Uncertain)))
	}

	countLine := strings.Join(countParts, " · ")
	if countLine == "" {
		countLine = styleLow.Render("no findings")
	}

	// Collect run and skipped scanner names.
	var runNames, skippedNames []string
	for _, r := range results {
		if r.Skipped {
			skippedNames = append(skippedNames, r.ScannerName)
		} else {
			runNames = append(runNames, r.ScannerName)
		}
	}

	scannerLine := "scanners: " + strings.Join(runNames, ", ")
	var lines []string
	if len(skippedNames) > 0 {
		skippedLine := styleUncertain.Render("skipped: " + strings.Join(skippedNames, ", "))
		lines = []string{countLine, "", scannerLine, skippedLine}
	} else {
		lines = []string{countLine, "", scannerLine}
	}

	// Inner width = longest visible line + 2 spaces padding.
	maxLen := 0
	for _, l := range lines {
		if n := lipgloss.Width(l); n > maxLen {
			maxLen = n
		}
	}
	innerWidth := maxLen + 2

	// Top border: ╭── Summary ──╮
	panelTitle := " Summary "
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
