// Package bad starts the fixtures as one target, either conforming or with exactly one mutation,
// and knows which tests each mutation must change.
package bad

import (
	"errors"
	"slices"
	"strings"

	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/goodas"
	"github.com/tripleWhammy/agentdeleg-conformance/fixtures/goodrs"
	"github.com/tripleWhammy/agentdeleg-conformance/internal/catalog"
)

// Good is the name of the variant with no mutation.
const Good = "good"

// ErrUnknownVariant is wrapped by the error Start returns for a name Variants does not list.
var ErrUnknownVariant = errors.New("bad: unknown variant")

// Variant is one known-bad fixture.
type Variant struct {
	Name   string
	Expect map[string]catalog.Status // every test id whose status differs from the good run, and the status it gets
}

// Variants returns the known-bad variants sorted by name (Good is not one of them).
func Variants() []Variant {
	row := func(name, id string, status catalog.Status) Variant {
		return Variant{Name: name, Expect: map[string]catalog.Status{id: status}}
	}
	// Built on every call, so the caller owns the slice and the maps.
	out := []Variant{
		row(goodas.MutAcceptExpiredActor, "DEL-08", catalog.Fail),
		row(goodas.MutAcceptExpiredSubject, "ADV-11", catalog.Fail),
		row(goodas.MutAcceptMissingSubjectType, "CORE-03", catalog.Fail),
		row(goodas.MutAllowScopeWidening, "ADV-08", catalog.Report),
		row(goodas.MutIgnoreActorTokenType, "CORE-04", catalog.Fail),
		row(goodas.MutIgnoreMayAct, "DEL-06", catalog.Report),
		row(goodas.MutIgnoreRevocation, "ADV-12", catalog.Fail),
		row(goodas.MutInvalidGrantOnMissingSubj, "CORE-02", catalog.Fail),
		row(goodas.MutIssueForUnknownTarget, "CORE-07", catalog.Fail),
		row(goodas.MutNoIssuedTokenType, "CORE-01", catalog.Fail),
		row(goodas.MutNoScopeInResponse, "CORE-06", catalog.Fail),
		row(goodrs.MutUsesPriorActor, "ADV-05", catalog.Fail),
		row(goodas.MutTrustAnyIssuer, "DEL-07", catalog.Fail),
	}
	slices.SortFunc(out, func(a, b Variant) int { return strings.Compare(a.Name, b.Name) })
	return out
}
