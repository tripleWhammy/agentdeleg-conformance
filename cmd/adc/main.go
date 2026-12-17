// Command adc checks how an authorization server handles delegated token exchange.
// This file is complete: it is written by the spec step and no bead changes it.
package main

import (
	"os"

	"github.com/tripleWhammy/agentdeleg-conformance/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdout, os.Stderr, cli.Deps{}))
}
