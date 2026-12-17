package cli

import (
	"io"
	"strings"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
)

// catalogCmd is `adc catalog`; args are the arguments after the command name.
func catalogCmd(args []string, stdout, stderr io.Writer, d Deps) int {
	var out []byte
	// The accepted command lines are few enough to list, which keeps every other one an error.
	// No argument contains a NUL byte, so the joined form is unambiguous.
	switch strings.Join(args, "\x00") {
	case "", "--format\x00md", "--format=md":
		out = catalog.Markdown(catalog.All())
	case "--format\x00json", "--format=json":
		data, err := catalog.JSON(catalog.All())
		if err != nil {
			_, _ = io.WriteString(stderr, "adc catalog: "+err.Error()+"\n")
			return runner.ExitUsage
		}
		out = data
	default:
		_, _ = io.WriteString(stderr, "adc catalog: invalid arguments; usage: adc catalog [--format md|json]\n")
		return runner.ExitUsage
	}
	if _, err := stdout.Write(out); err != nil {
		_, _ = io.WriteString(stderr, "adc catalog: write output: "+err.Error()+"\n")
		return runner.ExitUsage
	}
	return runner.ExitOK
}
