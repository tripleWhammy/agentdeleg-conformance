package delegation_test

import (
	"testing"

	"github.com/tripleWhammy/agentdeleg-conformance/profiles/delegation"
	"github.com/tripleWhammy/agentdeleg-conformance/tests/go/selftest"
)

const profile = "delegation"

func TestTestsMatchTheCatalogue(t *testing.T) {
	selftest.CheckTests(t, profile, delegation.Tests)
}

// ADC-AC-01 for this profile.
func TestO8AC01_EveryTestPassesOnTheGoodFixtures(t *testing.T) {
	selftest.CheckGood(t, profile, delegation.Tests())
}

// ADC-AC-02 for this profile.
func TestO8AC02_EachBadVariantChangesExactlyItsOwnTests(t *testing.T) {
	selftest.CheckVariants(t, profile, delegation.Tests)
}

// A target that never answers gives errors, never failures.
func TestUnreachableTargetGivesErrors(t *testing.T) {
	selftest.CheckUnreachable(t, profile, delegation.Tests())
}
