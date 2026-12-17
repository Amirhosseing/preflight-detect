package report

import (
	"bytes"
	"html/template"
	"strings"
)

type htmlFinding struct {
	Severity       string
	RuleID         string
	Title          string
	Description    string
	Session        string
	Timestamp      string
	Evidence       string
	Tags           []string
	References     []string
	FalsePositives []string
}

type htmlData struct {
	Version    string
	Files      int
	Events     int
	Sessions   int
	Rules      int
	Findings   int
	Critical   int
	High       int
	Medium     int
	Low        int
	Redactions int
	Items      []htmlFinding
	Warnings   []string
}

var scanHTMLTemplate = template.Must(template.New("scan").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Preflight Detect Report</title>
<style>
:root { --bg:#0b1020; --panel:#121a2f; --line:#24304f; --text:#e7ecf7; --muted:#93a1c0; --crit:#ff5d6c; --high:#ff9252; --med:#ffd166; --low:#6ecbff; --ok:#4ade80; }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--text); font:15px/1.55 ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif; }
main { max-width: 1040px; margin: 0 auto; padding: 40px 24px 80px; }
header { display:flex; justify-content:space-between; align-items:baseline; gap:16px; flex-wrap:wrap; border-bottom:1px solid var(--line); padding-bottom:18px; margin-bottom:24px; }
h1 { margin:0; font-size:26px; letter-spacing:-0.02em; }
.brand { color:#7dd3fc; }
.version { color:var(--muted); font-size:13px; }
.stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:12px; margin-bottom:26px; }
.stat { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:14px 16px; }
.stat b { display:block; font-size:24px; }
.stat span { color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:0.08em; }
.bar { display:flex; gap:8px; flex-wrap:wrap; margin: 0 0 26px; }
.pill { border-radius:999px; padding:4px 10px; font-size:12px; font-weight:700; border:1px solid var(--line); }
.critical { color:var(--crit); border-color:rgba(255,93,108,.4); background:rgba(255,93,108,.08); }
.high { color:var(--high); border-color:rgba(255,146,82,.4); background:rgba(255,146,82,.08); }
.medium { color:var(--med); border-color:rgba(255,209,102,.4); background:rgba(255,209,102,.08); }
.low { color:var(--low); border-color:rgba(110,203,255,.4); background:rgba(110,203,255,.08); }
.info { color:var(--muted); }
.finding { background:var(--panel); border:1px solid var(--line); border-left:4px solid var(--line); border-radius:10px; padding:18px 20px; margin-bottom:14px; }
.finding.critical { border-left-color:var(--crit); background:var(--panel); }
.finding.high { border-left-color:var(--high); background:var(--panel); }
.finding.medium { border-left-color:var(--med); background:var(--panel); }
.finding.low { border-left-color:var(--low); background:var(--panel); }
.finding h2 { margin:0 0 6px; font-size:17px; }
.finding h2 .id { color:#7dd3fc; font-family:ui-monospace, SFMono-Regular, Consolas, monospace; margin-right:8px; }
.evidence { margin:10px 0; padding:10px 12px; border-radius:8px; background:#0a0f1c; border:1px solid var(--line); font-family:ui-monospace, SFMono-Regular, Consolas, monospace; font-size:12.5px; overflow-wrap:anywhere; }
.meta { color:var(--muted); font-size:12.5px; display:flex; gap:16px; flex-wrap:wrap; margin:8px 0; }
.tags { display:flex; gap:6px; flex-wrap:wrap; margin-top:10px; }
.tag { font-size:11.5px; color:#b7c5e3; background:#0a0f1c; border:1px solid var(--line); border-radius:6px; padding:2px 7px; }
.fp { color:var(--muted); font-size:12.5px; margin-top:10px; }
.empty { background:rgba(74,222,128,.08); border:1px solid rgba(74,222,128,.35); color:#b9f6ca; border-radius:10px; padding:18px; }
.warn { color:var(--muted); font-size:12.5px; }
footer { margin-top:32px; color:var(--muted); font-size:12px; border-top:1px solid var(--line); padding-top:14px; }
</style>
</head>
<body>
<main>
<header>
  <h1><span class="brand">Preflight</span> Detect</h1>
  <div class="version">v{{.Version}} · agentic detection report</div>
</header>
<section class="stats">
  <div class="stat"><b>{{.Findings}}</b><span>Findings</span></div>
  <div class="stat"><b>{{.Events}}</b><span>Events analyzed</span></div>
  <div class="stat"><b>{{.Sessions}}</b><span>Sessions</span></div>
  <div class="stat"><b>{{.Files}}</b><span>Files scanned</span></div>
  <div class="stat"><b>{{.Rules}}</b><span>Rules loaded</span></div>
  <div class="stat"><b>{{.Redactions}}</b><span>Secrets redacted</span></div>
</section>
{{if .Findings}}
<div class="bar">
  {{if .Critical}}<span class="pill critical">CRITICAL {{.Critical}}</span>{{end}}
  {{if .High}}<span class="pill high">HIGH {{.High}}</span>{{end}}
  {{if .Medium}}<span class="pill medium">MEDIUM {{.Medium}}</span>{{end}}
  {{if .Low}}<span class="pill low">LOW {{.Low}}</span>{{end}}
</div>
{{range .Items}}
<article class="finding {{.Severity}}">
  <h2><span class="id">{{.RuleID}}</span>{{.Title}}</h2>
  <div class="meta">
    <span>severity: <strong>{{.Severity}}</strong></span>
    {{if .Session}}<span>session: {{.Session}}</span>{{end}}
    {{if .Timestamp}}<span>time: {{.Timestamp}}</span>{{end}}
  </div>
  <div class="evidence">{{.Evidence}}</div>
  <p>{{.Description}}</p>
  {{if .Tags}}<div class="tags">{{range .Tags}}<span class="tag">{{.}}</span>{{end}}</div>{{end}}
  {{if .FalsePositives}}<div class="fp"><strong>Possible benign causes:</strong> {{range $i, $v := .FalsePositives}}{{if $i}}; {{end}}{{$v}}{{end}}</div>{{end}}
</article>
{{end}}
{{else}}
<div class="empty">No detections fired. The traces were scanned against all {{.Rules}} rules.</div>
{{end}}
{{if .Warnings}}
<h2 style="font-size:15px;margin-top:26px;color:var(--muted)">Warnings</h2>
{{range .Warnings}}<div class="warn">! {{.}}</div>{{end}}
{{end}}
<footer>Generated offline by preflight-detect. Secret-like values were redacted before reports were written. Findings are investigative leads, not proof of compromise.</footer>
</main>
</body>
</html>
`))

// RenderScanHTML renders a self-contained HTML scan report.
func RenderScanHTML(r ScanReport) (string, error) {
	counts := r.SeverityCounts()
	data := htmlData{
		Version:    r.Version,
		Files:      r.FilesScanned,
		Events:     r.EventsScanned,
		Sessions:   r.Sessions,
		Rules:      r.RulesLoaded,
		Findings:   len(r.Findings),
		Critical:   counts["critical"],
		High:       counts["high"],
		Medium:     counts["medium"],
		Low:        counts["low"],
		Redactions: r.Redactions,
		Warnings:   r.Warnings,
	}
	for _, f := range r.Findings {
		data.Items = append(data.Items, htmlFinding{
			Severity:       f.Severity,
			RuleID:         f.RuleID,
			Title:          f.Title,
			Description:    f.Description,
			Session:        f.SessionID,
			Timestamp:      f.Timestamp,
			Evidence:       f.Evidence,
			Tags:           f.Tags,
			References:     f.References,
			FalsePositives: f.FalsePositives,
		})
	}
	var buf bytes.Buffer
	if err := scanHTMLTemplate.Execute(&buf, data); err != nil {
		return "", err
	}
	return strings.TrimLeft(buf.String(), "\n"), nil
}
