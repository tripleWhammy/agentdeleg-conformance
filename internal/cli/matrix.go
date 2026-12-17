package cli

import (
	"errors"
	"io"
	"strings"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/report"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
)

// matrixCmd is `adc matrix`; args are the arguments after the command name.
func matrixCmd(args []string, stdout, stderr io.Writer, d Deps) int {
	fail := func(message string) int {
		_, _ = io.WriteString(stderr, "adc matrix: "+message+"\n")
		return runner.ExitUsage
	}
	dir, format, err := matrixArgs(args)
	if err != nil {
		return fail(err.Error() + "; usage: adc matrix <results-dir> [--format md|html]")
	}
	docs, err := report.LoadDir(dir)
	if err != nil {
		return fail(err.Error())
	}
	out, err := report.Matrix(docs, format)
	if err != nil {
		return fail(err.Error())
	}
	if _, err := stdout.Write(out); err != nil {
		return fail("write output: " + err.Error())
	}
	return runner.ExitOK
}

// matrixArgs reads the command line by hand: the flag package stops at the first argument that is
// not a flag, and here the flag may also follow the directory.
func matrixArgs(args []string) (dir, format string, err error) {
	format = "md"
	var dirs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch value, joined := strings.CutPrefix(arg, "--format="); {
		case joined:
			format = value
		case arg == "--format":
			if i++; i == len(args) {
				return "", "", errors.New("--format needs a value")
			}
			format = args[i]
		case strings.HasPrefix(arg, "-"):
			return "", "", errors.New("unknown flag " + arg)
		default:
			dirs = append(dirs, arg)
		}
	}
	if len(dirs) != 1 || dirs[0] == "" {
		return "", "", errors.New("exactly one results directory is needed")
	}
	if format != "md" && format != "html" {
		return "", "", errors.New("unknown format " + format)
	}
	return dirs[0], format, nil
}
