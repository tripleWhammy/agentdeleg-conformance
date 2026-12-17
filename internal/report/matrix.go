package report

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
)

// matrix is the tests-by-targets table before it is written in a format.
type matrix struct {
	Columns []string
	Rows    []matrixRow
}

type matrixRow struct {
	ID    string
	Level catalog.Level
	Cells []matrixCell // one per column
}

type matrixCell struct {
	Found  bool // false when the document has no result for the test
	Status catalog.Status
}

// buildMatrix arranges docs, none of them nil, into columns in the order given and rows by level.
func buildMatrix(docs []*Document) matrix {
	var m matrix
	used := map[string]int{}
	levelOf := map[string]catalog.Level{}
	statusOf := make([]map[string]catalog.Status, len(docs))
	var ids []string
	for i, d := range docs {
		title := d.Target.Name
		used[title]++
		if n := used[title]; n > 1 {
			title += " #" + strconv.Itoa(n)
		}
		m.Columns = append(m.Columns, title)
		statusOf[i] = map[string]catalog.Status{}
		for _, r := range d.Results {
			statusOf[i][r.ID] = r.Status
			if _, seen := levelOf[r.ID]; !seen {
				levelOf[r.ID] = r.Level
				ids = append(ids, r.ID)
			}
		}
	}

	// position is the place of each catalogue id; every other id sorts after all of them.
	position := map[string]int{}
	for i, e := range catalog.All() {
		position[e.ID] = i
		if _, found := levelOf[e.ID]; found {
			levelOf[e.ID] = e.Level
		}
	}
	place := func(id string) int {
		if p, ok := position[id]; ok {
			return p
		}
		return len(position)
	}
	slices.SortFunc(ids, func(a, b string) int {
		return cmp.Or(
			cmp.Compare(levelRank(levelOf[a]), levelRank(levelOf[b])),
			cmp.Compare(place(a), place(b)),
			strings.Compare(a, b),
		)
	})

	for _, id := range ids {
		row := matrixRow{ID: id, Level: levelOf[id]}
		for i := range docs {
			status, found := statusOf[i][id]
			row.Cells = append(row.Cells, matrixCell{Found: found, Status: status})
		}
		m.Rows = append(m.Rows, row)
	}
	return m
}

// levelRank orders the rows: MUST first. A level no valid document has goes last.
func levelRank(l catalog.Level) int {
	order := []catalog.Level{catalog.Must, catalog.Should, catalog.Policy, catalog.Draft}
	if i := slices.Index(order, l); i >= 0 {
		return i
	}
	return len(order)
}
