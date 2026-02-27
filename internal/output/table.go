// Package output provides formatters that render a RiskReport to different output formats.
package output

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/fatih/color"
	"github.com/olekukonko/tablewriter"
	"github.com/olekukonko/tablewriter/tw"

	"github.com/Pringled/agentguard-go/internal/models"
)

// severity color functions — match the Python Rich colors exactly.
var (
	colorLow      = color.New(color.FgGreen).SprintFunc()
	colorModerate = color.New(color.FgYellow).SprintFunc()
	colorHigh     = color.New(color.FgRed).SprintFunc()
	colorCritical = color.New(color.FgRed, color.Bold).SprintFunc()
)

// severityColored returns the severity string wrapped in ANSI color codes.
func severityColored(s models.Severity) string {
	switch s {
	case models.SeverityLow:
		return colorLow(string(s))
	case models.SeverityModerate:
		return colorModerate(string(s))
	case models.SeverityHigh:
		return colorHigh(string(s))
	case models.SeverityCritical:
		return colorCritical(string(s))
	default:
		return string(s)
	}
}

// TableFormatter renders scan results as a colored terminal table with a summary section.
type TableFormatter struct {
	// Out is the writer to render to. Defaults to os.Stdout when nil.
	Out io.Writer
}

// Render prints the scan report as a terminal table followed by a risk score summary.
func (f TableFormatter) Render(report models.RiskReport) {
	w := f.Out
	if w == nil {
		w = os.Stdout
	}

	// Collect findings from all non-skipped results.
	var allFindings []models.Finding
	for _, result := range report.ScanResults {
		if !result.Skipped {
			allFindings = append(allFindings, result.Findings...)
		}
	}

	if len(allFindings) == 0 {
		fmt.Fprintln(w, colorLow("No findings — low risk environment"))
	} else {
		table := tablewriter.NewTable(w,
			tablewriter.WithConfig(tablewriter.Config{
				Header: tw.CellConfig{
					Formatting: tw.CellFormatting{AutoFormat: tw.Off},
				},
				Row: tw.CellConfig{
					Formatting: tw.CellFormatting{AutoFormat: tw.Off},
					Alignment: tw.CellAlignment{
						PerColumn: []tw.Align{tw.AlignLeft, tw.AlignLeft, tw.AlignLeft, tw.AlignLeft},
					},
					ColMaxWidths: tw.CellWidth{
						PerColumn: tw.Mapper[int, int]{
							0: 20,
							1: 30,
							2: 10,
						},
					},
				},
				Behavior: tw.Behavior{TrimSpace: tw.On},
			}),
		)

		table.Header("Scanner", "Resource", "Severity", "Description")
		for _, finding := range allFindings {
			_ = table.Append(
				finding.Scanner,
				finding.Resource,
				severityColored(finding.Severity),
				finding.Description,
			)
		}
		_ = table.Render()
	}

	// Summary section.
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Risk Summary")
	fmt.Fprintln(w, strings.Repeat("─", 50))
	printScore(w, "Financial       ", report.Financial)
	printScore(w, "Mutation        ", report.Mutation)
	printScore(w, "Secret Exposure ", report.SecretExposure)
	fmt.Fprintln(w)
	fmt.Fprintln(w, recommendation(report))
}

// printScore writes a single score line to w.
func printScore(w io.Writer, label string, score *models.RiskScore) {
	if score == nil {
		fmt.Fprintf(w, "%s N/A\n", label)
		return
	}
	colored := severityColored(score.Label)
	fmt.Fprintf(w, "%s %.1f / 10  [%s]\n", label, score.Score, colored)
}

// recommendation returns a one-line recommendation string based on the highest risk score.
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
