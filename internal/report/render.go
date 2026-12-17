package report

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// resultsName is the file LoadDir looks for in each sub-directory.
const resultsName = "results.json"

// Markdown renders report.md.
func Markdown(doc *Document) []byte {
	if doc == nil {
		return nil
	}
	var b strings.Builder
	b.WriteString("# Conformance report: " + escapeCell(doc.Target.Name) + "\n\n")
	for _, item := range [][2]string{
		{"Version", doc.Target.Version},
		{"Kind", doc.Target.Kind},
		{"Run at", doc.RunAt},
		{"Authorised by", doc.AuthorisedBy},
		{"Profiles", strings.Join(doc.Profiles, ", ")},
		{"Suite version", doc.SuiteVersion},
	} {
		b.WriteString("- " + item[0] + ": " + escapeCell(item[1]) + "\n")
	}
	s := doc.Summary
	b.WriteString("\n## Summary\n\n")
	b.WriteString("| must_fail | should_fail | pass | report | skipped | error |\n")
	b.WriteString("|---|---|---|---|---|---|\n")
	fmt.Fprintf(&b, "| %d | %d | %d | %d | %d | %d |\n", s.MustFail, s.ShouldFail, s.Pass, s.Report, s.Skipped, s.Error)
	b.WriteString("\n## Results\n\n")
	writeRow(&b, "Id", "Title", "Level", "Status", "Observed")
	writeSeparator(&b, 5)
	for _, r := range doc.Results {
		writeRow(&b, r.ID, r.Title, levelLabel(r), string(r.Status), r.Observed)
	}
	return []byte(b.String())
}

// HTML renders report.html with html/template.
func HTML(doc *Document) ([]byte, error) {
	if doc == nil {
		return nil, errors.New("report: no document to render")
	}
	view := reportView{Document: doc, Profiles: strings.Join(doc.Profiles, ", ")}
	for _, r := range doc.Results {
		view.Rows = append(view.Rows, reportRow{Result: r, LevelLabel: levelLabel(r)})
	}
	return execute(reportTemplate, view)
}

// LoadDir reads every <dir>/<name>/results.json.
func LoadDir(dir string) ([]*Document, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("report: read results directory %s: %w", dir, err)
	}
	var docs []*Document
	// ReadDir sorts by file name, so the stable sort below breaks ties by directory name.
	for _, e := range entries {
		sub := filepath.Join(dir, e.Name())
		// Stat rather than e.IsDir: a symbolic link to a run directory counts as one.
		if info, err := os.Stat(sub); err != nil || !info.IsDir() {
			continue
		}
		path := filepath.Join(sub, resultsName)
		// Lstat tells an absent file from a dangling link, which is a file that cannot be read.
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		}
		doc, err := loadFile(path)
		if err != nil {
			return nil, fmt.Errorf("report: load %s: %w", path, err)
		}
		docs = append(docs, doc)
	}
	if len(docs) == 0 {
		return nil, fmt.Errorf("report: no %s in any sub-directory of %s", resultsName, dir)
	}
	slices.SortStableFunc(docs, func(a, b *Document) int { return strings.Compare(a.Target.Name, b.Target.Name) })
	return docs, nil
}

// loadFile reads and parses one results.json.
func loadFile(path string) (*Document, error) {
	// Checked before opening: opening a named pipe would block until something writes to it.
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	// One byte over the cap is enough for Parse to refuse the file; nothing is truncated silently.
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Matrix renders the tests-by-targets table; format is "md" or "html".
func Matrix(docs []*Document, format string) ([]byte, error) {
	if format != "md" && format != "html" {
		return nil, fmt.Errorf("report: unknown matrix format %q, want md or html", format)
	}
	if len(docs) == 0 {
		return nil, errors.New("report: no documents for the matrix")
	}
	if slices.Contains(docs, nil) {
		return nil, errors.New("report: nil document in the matrix")
	}
	m := buildMatrix(docs)
	if format == "html" {
		return execute(matrixTemplate, m)
	}
	var b strings.Builder
	writeRow(&b, append([]string{"Test", "Level"}, m.Columns...)...)
	writeSeparator(&b, 2+len(m.Columns))
	for _, row := range m.Rows {
		cells := []string{row.ID, string(row.Level)}
		for _, c := range row.Cells {
			if c.Found {
				cells = append(cells, string(c.Status))
			} else {
				cells = append(cells, "-")
			}
		}
		writeRow(&b, cells...)
	}
	return []byte(b.String()), nil
}

// levelLabel is the text of a result's Level cell.
func levelLabel(r Result) string {
	if r.Draft != "" {
		return "DRAFT (draft:" + r.Draft + ")"
	}
	return string(r.Level)
}

// cellEscaper makes a value from a document safe in Markdown. "\r\n" is listed before its parts
// so that it becomes one space.
var cellEscaper = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "|", `\|`, "<", "&lt;", ">", "&gt;")

func escapeCell(s string) string { return cellEscaper.Replace(s) }

// writeRow writes one Markdown table row, escaping every cell.
func writeRow(b *strings.Builder, cells ...string) {
	b.WriteString("|")
	for _, c := range cells {
		b.WriteString(" " + escapeCell(c) + " |")
	}
	b.WriteString("\n")
}

// writeSeparator writes the line under a Markdown table header.
func writeSeparator(b *strings.Builder, columns int) {
	b.WriteString("|" + strings.Repeat("---|", columns) + "\n")
}
