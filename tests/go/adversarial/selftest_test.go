package adversarial_test

import (
	"testing"

	"github.com/tripleWhammy/agentdeleg-conformance/profiles/adversarial"
	"github.com/tripleWhammy/agentdeleg-conformance/tests/go/selftest"
)

const profile = "adversarial"

func TestTestsMatchTheCatalogue(t *testing.T) {
	selftest.CheckTests(t, profile, adversarial.Tests)
}

// ADC-AC-01 for this profile.
func TestO8AC01_EveryTestPassesOnTheGoodFixtures(t *testing.T) {
	selftest.CheckGood(t, profile, adversarial.Tests())
}

// ADC-AC-02 for this profile.
func TestO8AC02_EachBadVariantChangesExactlyItsOwnTests(t *testing.T) {
	selftest.CheckVariants(t, profile, adversarial.Tests)
}

// A target that never answers gives errors, never failures.
func TestUnreachableTargetGivesErrors(t *testing.T) {
	selftest.CheckUnreachable(t, profile, adversarial.Tests())
}
