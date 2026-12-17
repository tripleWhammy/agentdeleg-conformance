package report

import (
	"bytes"
	"fmt"
	"html/template"
)

// The templates are self-contained: an inline style, no script and nothing loaded from anywhere.
// html/template escapes every value for the place it is written in.

// reportView is what reportTemplate renders. Profiles hides Document.Profiles with the joined text.
type reportView struct {
	*Document
	Profiles string
	Rows     []reportRow
}

type reportRow struct {
	Result
	LevelLabel string
}

const pageStyle = `<style>
body { font-family: sans-serif; margin: 2em; }
table { border-collapse: collapse; margin-bottom: 1em; }
th, td { border: 1px solid #bbb; padding: 0.3em 0.6em; text-align: left; vertical-align: top; }
.status-fail { background: #fdd; }
.status-error { background: #fed; }
.status-report { background: #ffd; }
.status-pass { background: #dfd; }
.status-skipped { background: #eee; }
</style>`

var reportTemplate = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Conformance report: {{.Target.Name}}</title>
` + pageStyle + `
</head>
<body>
<h1>Conformance report: {{.Target.Name}}</h1>
<ul>
<li>Version: {{.Target.Version}}</li>
<li>Kind: {{.Target.Kind}}</li>
<li>Run at: {{.RunAt}}</li>
<li>Authorised by: {{.AuthorisedBy}}</li>
<li>Profiles: {{.Profiles}}</li>
<li>Suite version: {{.SuiteVersion}}</li>
</ul>
<h2>Summary</h2>
<table>
<tr><th>must_fail</th><th>should_fail</th><th>pass</th><th>report</th><th>skipped</th><th>error</th></tr>
{{with .Summary}}<tr><td>{{.MustFail}}</td><td>{{.ShouldFail}}</td><td>{{.Pass}}</td><td>{{.Report}}</td><td>{{.Skipped}}</td><td>{{.Error}}</td></tr>{{end}}
</table>
<h2>Results</h2>
<table>
<tr><th>Id</th><th>Title</th><th>Level</th><th>Status</th><th>Observed</th></tr>
{{range .Rows}}<tr class="status-{{.Status}}"><td>{{.ID}}</td><td>{{.Title}}</td><td>{{.LevelLabel}}</td><td>{{.Status}}</td><td>{{.Observed}}</td></tr>
{{end}}</table>
</body>
</html>
`))

var matrixTemplate = template.Must(template.New("matrix").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Conformance matrix</title>
` + pageStyle + `
</head>
<body>
<h1>Conformance matrix</h1>
<table>
<tr><th>Test</th><th>Level</th>{{range .Columns}}<th>{{.}}</th>{{end}}</tr>
{{range .Rows}}<tr><td>{{.ID}}</td><td>{{.Level}}</td>{{range .Cells}}{{if .Found}}<td class="status-{{.Status}}">{{.Status}}</td>{{else}}<td>-</td>{{end}}{{end}}</tr>
{{end}}</table>
</body>
</html>
`))

// execute renders data into memory, so that a failure gives no partial document.
func execute(t *template.Template, data any) ([]byte, error) {
	var b bytes.Buffer
	if err := t.Execute(&b, data); err != nil {
		return nil, fmt.Errorf("report: render %s: %w", t.Name(), err)
	}
	return b.Bytes(), nil
}
