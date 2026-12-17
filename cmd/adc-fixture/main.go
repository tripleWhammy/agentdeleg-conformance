// Command adc-fixture serves the reference fixtures as one local target.
// This file is complete: it is written by the spec step and no bead changes it.
package main

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/bad"
)

func main() {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	stop := make(chan struct{})
	go func() {
		<-sig
		close(stop)
	}()
	os.Exit(bad.Main(os.Args[1:], os.Stdout, os.Stderr, stop))
}
