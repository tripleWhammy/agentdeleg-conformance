// Package cli is the adc command line: usage, flags and exit codes.
package cli

import (
	"io"
	"net/http"
	"time"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/safety"
)

// Deps are the outside things a command touches. The zero value is production.
type Deps struct {
	Getenv    func(string) string // nil means os.Getenv
	Resolver  safety.Resolver     // nil means net.DefaultResolver
	Transport http.RoundTripper   // nil means a new http.Transport that honours the proxy environment
	Tests     []runner.Test       // nil means profiles.All()
	Now       func() time.Time    // nil means time.Now
}

// Main runs adc with args (without the program name) and returns the exit code.
func Main(args []string, stdout, stderr io.Writer, d Deps) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usage)
		return runner.ExitUsage
	}
	switch args[0] {
	case "help", "-h", "--help":
		_, _ = io.WriteString(stdout, usage)
		return runner.ExitOK
	case "run":
		return runCmd(args[1:], stdout, stderr, d)
	case "matrix":
		return matrixCmd(args[1:], stdout, stderr, d)
	case "catalog":
		return catalogCmd(args[1:], stdout, stderr, d)
	}
	// Concatenated rather than %q: the argument is shown as given.
	_, _ = io.WriteString(stderr, "adc: unknown command \""+args[0]+"\"\n"+usage)
	return runner.ExitUsage
}

// usage is printed for no arguments, for help and after an unknown command.
const usage = `adc checks how an authorization server handles delegated token exchange.
Run it only against servers you run or are authorised to test.

Usage:
  adc run --target <file> [--profile core,delegation,adversarial,audit] [--out <dir>] [--i-am-authorized]
  adc matrix <results-dir> [--format md|html]
  adc catalog [--format md|json]
  adc help

Exit codes:
  0  no MUST failure
  1  at least one MUST failure
  2  usage, config or output error
  3  safety refusal, no request sent
  4  at least one error, and every result is error or skipped
`
