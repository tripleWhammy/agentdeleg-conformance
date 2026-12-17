// Package profiles joins the four profiles. This file is complete: it is written by the spec step
// and no bead changes it.
package profiles

import (
	"github.com/tripleWhammy/agentdeleg-conformance/internal/runner"
	"github.com/tripleWhammy/agentdeleg-conformance/profiles/adversarial"
	"github.com/tripleWhammy/agentdeleg-conformance/profiles/audit"
	"github.com/tripleWhammy/agentdeleg-conformance/profiles/core"
	"github.com/tripleWhammy/agentdeleg-conformance/profiles/delegation"
)

// All returns every test of every profile, in catalogue order.
func All() []runner.Test {
	var all []runner.Test
	all = append(all, core.Tests()...)
	all = append(all, delegation.Tests()...)
	all = append(all, adversarial.Tests()...)
	all = append(all, audit.Tests()...)
	return all
}
