package land

import (
	"context"
	"fmt"
	"slices"

	"github.com/sadbox/dep-review/internal/gh"
)

// siblings is what the gate's comments on the other open Dependabot pull
// requests of the repository remember about the content keys in keys:
// for each such comment, its marker with only those entries. A pull
// request carries the same read as another when a release moves several
// modules, and Dependabot opens a pull request for each (spec section 11,
// amendment 91). Only a comment the gate app wrote is looked at, as for a
// pull request's own (findComment), and only the open pull requests: one
// that merged put its update into the default branch, and a pull request
// rebased onto that no longer carries the read. The error is GitHub not
// answering.
func siblings(ctx context.Context, cfg Config, number int, keys map[string]bool) ([]marker, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	found, err := openMarkers(ctx, cfg)
	if err != nil {
		return nil, err
	}
	var out []marker
	for _, o := range found {
		if o.number == number {
			continue
		}
		m := marker{Fingerprint: o.marker.Fingerprint}
		for _, e := range o.marker.Cache {
			if keys[e.Key] {
				m.Cache = append(m.Cache, e)
			}
		}
		if len(m.Cache) > 0 {
			out = append(out, m)
		}
	}
	return out, nil
}

// RememberedKeys is every content key the gate's comments on the open
// Dependabot pull requests of the repository remember a verdict for under
// this build's reviewer fingerprint, sorted. It is for a job that holds
// only a read-only token, to say which reads need not be put before the
// model (spec section 11, amendments 64 and 91). A hint and never a
// verdict: publish reads the comments itself, and a key listed wrongly
// costs a question or leaves a read waiting.
func RememberedKeys(ctx context.Context, cfg Config) ([]string, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	fingerprint, err := reviewer()
	if err != nil {
		return nil, err
	}
	found, err := openMarkers(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return rememberedKeys(found, fingerprint), nil
}

// rememberedKeys is the keys the markers remember under fingerprint,
// sorted and each once.
func rememberedKeys(found []openMarker, fingerprint string) []string {
	var keys []string
	for _, o := range found {
		if o.marker.Fingerprint != fingerprint {
			continue
		}
		for _, e := range o.marker.Cache {
			keys = append(keys, e.Key)
		}
	}
	slices.Sort(keys)
	return slices.Compact(keys)
}

// openMarker is an open Dependabot pull request of the repository and the
// gate's comment on it, read.
type openMarker struct {
	number int
	pull   pull
	// comment is the gate's comment, or nil; marker is its marker, the
	// zero marker when it has none this version reads.
	comment *comment
	marker  marker
}

// openMarkers reads the gate's comment on every open Dependabot pull
// request of the repository (pull.dependabots), lowest number first.
func openMarkers(ctx context.Context, cfg Config) ([]openMarker, error) {
	pulls, err := gh.List[pull](ctx, cfg.GitHub, fmt.Sprintf("repos/%s/pulls?state=open", cfg.Repo))
	if err != nil {
		return nil, err
	}
	var found []openMarker
	for _, pr := range pulls {
		if !pr.dependabots(cfg.Repo) {
			continue
		}
		c, err := findComment(ctx, cfg, pr.Number)
		if err != nil {
			return nil, err
		}
		o := openMarker{number: pr.Number, pull: pr, comment: c}
		if c != nil {
			o.marker, _ = parseMarker(c.Body)
		}
		found = append(found, o)
	}
	slices.SortFunc(found, func(a, b openMarker) int { return a.number - b.number })
	return found, nil
}
