/*
html.go

Self-contained HTML report generation

Renders a scan result as a single HTML document with inline CSS (no
external stylesheets or scripts) so it can be attached to an incident
report and opened anywhere. Findings are grouped by severity with a
pure-CSS summary bar. Uses html/template so evidence strings that may
contain markup are auto-escaped.
*/

package report

import (
	"fmt"
	"html/template"
	"os"
	"sort"

	"sentinel/pkg/types"
)

// severityHex maps severities to the colors used in the report, mirroring
// the terminal renderer's color scheme.
var severityHex = map[types.Severity]string{
	types.SeverityCritical: "#b91c1c",
	types.SeverityHigh:     "#dc2626",
	types.SeverityMedium:   "#d97706",
	types.SeverityLow:      "#0891b2",
	types.SeverityInfo:     "#6b7280",
}

type htmlFinding struct {
	types.Finding
	Label string
	Color string
}

type htmlBar struct {
	Label   string
	Count   int
	Color   string
	Percent float64
}

type htmlView struct {
	Result   types.ScanResult
	ScanTime string
	Findings []htmlFinding
	Bars     []htmlBar
	Total    int
}

func buildHTMLView(result types.ScanResult) htmlView {
	findings := make([]types.Finding, len(result.Findings))
	copy(findings, result.Findings)
	sort.Slice(findings, func(i, j int) bool {
		return findings[i].Severity > findings[j].Severity
	})

	rows := make([]htmlFinding, 0, len(findings))
	for _, f := range findings {
		rows = append(rows, htmlFinding{
			Finding: f,
			Label:   f.Severity.Label(),
			Color:   severityHex[f.Severity],
		})
	}

	s := result.Summary
	total := s.Critical + s.High + s.Medium + s.Low + s.Info
	bars := []htmlBar{
		{"CRITICAL", s.Critical, severityHex[types.SeverityCritical], 0},
		{"HIGH", s.High, severityHex[types.SeverityHigh], 0},
		{"MEDIUM", s.Medium, severityHex[types.SeverityMedium], 0},
		{"LOW", s.Low, severityHex[types.SeverityLow], 0},
		{"INFO", s.Info, severityHex[types.SeverityInfo], 0},
	}
	for i := range bars {
		if total > 0 {
			bars[i].Percent = float64(bars[i].Count) / float64(total) * 100
		}
	}

	return htmlView{
		Result:   result,
		ScanTime: result.ScanTime.Format("2006-01-02 15:04:05 MST"),
		Findings: rows,
		Bars:     bars,
		Total:    total,
	}
}

var htmlReportTemplate = template.Must(
	template.New("report").Parse(htmlReportSrc),
)

// RenderHTML returns the HTML report document as bytes.
func RenderHTML(result types.ScanResult) ([]byte, error) {
	var buf []byte
	w := &byteWriter{&buf}
	if err := htmlReportTemplate.Execute(w, buildHTMLView(result)); err != nil {
		return nil, fmt.Errorf("rendering html: %w", err)
	}
	return buf, nil
}

// PrintHTML writes the HTML report to stdout.
func PrintHTML(result types.ScanResult) error {
	if err := htmlReportTemplate.Execute(
		os.Stdout, buildHTMLView(result),
	); err != nil {
		return fmt.Errorf("rendering html: %w", err)
	}
	return nil
}

type byteWriter struct{ buf *[]byte }

func (w *byteWriter) Write(p []byte) (int, error) {
	*w.buf = append(*w.buf, p...)
	return len(p), nil
}

const htmlReportSrc = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>sentinel report - {{.Result.Hostname}}</title>
<style>
  :root { color-scheme: light dark; }
  body { font-family: -apple-system, system-ui, sans-serif; margin: 0;
         background: #0f172a; color: #e2e8f0; }
  .wrap { max-width: 960px; margin: 0 auto; padding: 24px; }
  header { border-bottom: 1px solid #334155; padding-bottom: 16px; margin-bottom: 24px; }
  h1 { margin: 0 0 4px; font-size: 22px; }
  .meta { color: #94a3b8; font-size: 13px; }
  .meta span { margin-right: 16px; }
  .bar { display: flex; height: 28px; border-radius: 6px; overflow: hidden;
         margin: 16px 0; background: #1e293b; }
  .bar > div { display: flex; align-items: center; justify-content: center;
               color: #fff; font-size: 12px; font-weight: 600; min-width: 0; }
  .legend { font-size: 12px; color: #94a3b8; margin-bottom: 24px; }
  .legend span { margin-right: 14px; }
  .dot { display: inline-block; width: 10px; height: 10px; border-radius: 2px;
         margin-right: 4px; vertical-align: middle; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #1e293b;
           vertical-align: top; }
  th { color: #94a3b8; font-weight: 600; border-bottom: 1px solid #334155; }
  .sev { font-weight: 700; white-space: nowrap; }
  .path { font-family: ui-monospace, monospace; color: #7dd3fc; word-break: break-all; }
  .evidence { font-family: ui-monospace, monospace; color: #cbd5e1; word-break: break-all; }
  .hash { font-family: ui-monospace, monospace; color: #64748b; font-size: 11px;
          word-break: break-all; }
  .empty { padding: 40px; text-align: center; color: #4ade80; font-size: 16px; }
  @media (prefers-color-scheme: light) {
    body { background: #f8fafc; color: #0f172a; }
    header { border-color: #e2e8f0; }
    th { border-color: #cbd5e1; } td { border-color: #e2e8f0; }
    .evidence { color: #334155; } .path { color: #0369a1; }
  }
</style>
</head>
<body>
<div class="wrap">
<header>
  <h1>sentinel persistence scan</h1>
  <div class="meta">
    <span>Host: <b>{{.Result.Hostname}}</b></span>
    <span>Scanned: {{.ScanTime}}</span>
    <span>Duration: {{.Result.DurationMs}}ms</span>
    <span>sentinel v{{.Result.Version}}</span>
  </div>
</header>

{{if .Total}}
<div class="bar">
  {{range .Bars}}{{if .Count}}<div style="width:{{printf "%.2f" .Percent}}%;background:{{.Color}}" title="{{.Label}}: {{.Count}}">{{.Count}}</div>{{end}}{{end}}
</div>
<div class="legend">
  {{range .Bars}}<span><span class="dot" style="background:{{.Color}}"></span>{{.Label}} {{.Count}}</span>{{end}}
</div>

<table>
  <thead><tr><th>Severity</th><th>Finding</th><th>Path / Evidence</th><th>MITRE</th></tr></thead>
  <tbody>
  {{range .Findings}}
    <tr>
      <td class="sev" style="color:{{.Color}}">{{.Label}}</td>
      <td>{{.Title}}<br><small style="color:#64748b">{{.Scanner}}</small></td>
      <td>
        <div class="path">{{.Path}}</div>
        {{if .Evidence}}<div class="evidence">{{.Evidence}}</div>{{end}}
        {{if .Hash}}<div class="hash">sha256:{{.Hash}}</div>{{end}}
      </td>
      <td>{{.MITRE}}</td>
    </tr>
  {{end}}
  </tbody>
</table>
{{else}}
<div class="empty">No persistence indicators found.</div>
{{end}}

</div>
</body>
</html>
`
