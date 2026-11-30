package docker

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sadbox/dep-review/internal/allow"
	"github.com/sadbox/dep-review/internal/facts"
)

// Spec section 11, amendment 83: a ghcr.io image is read by its full
// name. The registry is asked for its anonymous pull token and for the
// digest the tag resolves to, and for nothing else: it has no time for a
// tag, so the publish job dates the pin. Only a listed image merges.

// The requests for ghcr.io/astral-sh/uv:0.13.10.
const (
	ghcrTokenURL = "GET https://ghcr.io/token?scope=repository%3Aastral-sh%2Fuv%3Apull&service=ghcr.io"
	ghcrHeadURL  = "HEAD https://ghcr.io/v2/astral-sh/uv/manifests/0.13.10"
)

var uvBump = oneLine("ghcr.io/astral-sh/uv:0.13.8@"+digestA, "ghcr.io/astral-sh/uv:0.13.10@"+digestB)

func healthyGHCR(t *testing.T) *fakeRegistry {
	return &fakeRegistry{t: t, answers: map[string][]fakeAnswer{
		ghcrTokenURL: {okToken}, ghcrHeadURL: {okHead},
	}}
}

func TestGHCR(t *testing.T) {
	policy := defaultPolicy(t)
	reg := healthyGHCR(t)
	res, err := gatherWith(t, reg, uvBump)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Shape.Holds() || len(res.Updates) != 1 {
		t.Fatalf("Shape %+v, %d updates", res.Shape, len(res.Updates))
	}
	u := res.Updates[0]
	checkExplained(t, u)
	if u.Name != "ghcr.io/astral-sh/uv" || u.From != "0.13.8@"+digestA || u.To != "0.13.10@"+digestB {
		t.Errorf("update %s %s -> %s", u.Name, u.From, u.To)
	}
	for name, f := range map[string]allow.Fact{"Listed": u.Listed, "Known": u.Known, "Bound": u.Bound, "Clean": u.Clean, "Increase": u.Increase} {
		if !f.Holds() {
			t.Errorf("%s = %+v, want it to hold", name, f)
		}
	}
	if !strings.Contains(u.Bound.Value, "tag 0.13.10 resolves to the pinned "+digestB) || u.Bound.Source != ghcrHeadURL {
		t.Errorf("Bound = %+v", u.Bound)
	}
	if !strings.Contains(u.Clean.Value, "ghcr.io has no deprecation mark to read") {
		t.Errorf("Clean = %+v", u.Clean)
	}
	// The token is ghcr.io's own, asked for once, and sent with the HEAD.
	if want := []string{ghcrTokenURL, ghcrHeadURL}; !reflect.DeepEqual(reg.asked, want) {
		t.Errorf("asked %v, want %v", reg.asked, want)
	}
	if want := []string{"", "Bearer t0ken"}; !reflect.DeepEqual(reg.bearer, want) {
		t.Errorf("Authorization headers %q, want %q", reg.bearer, want)
	}

	// The registry has no clock for a tag: the fact is unknown, with the
	// registry as its source, and not an outage. That is the form the
	// publish job dates from its own first evaluation.
	seen := u.FirstSeen
	if seen.Known() || seen.Unavailable || seen.Source != ghcrHeadURL || !strings.Contains(seen.Value, "ghcr.io gives no time for a tag") {
		t.Errorf("FirstSeen = %+v", seen)
	}
	first := time.Date(2026, 11, 30, 6, 0, 0, 0, time.UTC)
	dated := datedByPublish(res, first)
	if d := decide(dated, policy, first.Add(71*time.Hour)); d.Outcome != allow.Wait {
		t.Errorf("71 hours after the gate first saw it: %s %v, want a wait", d.Outcome, d.Reasons)
	}
	if d := decide(dated, policy, first.Add(73*time.Hour)); d.Outcome != allow.Merge {
		t.Errorf("73 hours after the gate first saw it: %s %v, want a merge", d.Outcome, d.Reasons)
	}
	// Undated, it is nobody's to merge.
	if d := decide(res, policy, first.Add(1000*time.Hour)); d.Outcome == allow.Merge {
		t.Errorf("without a first-seen time: %s, want no merge", d.Outcome)
	}
}

func TestGHCRListed(t *testing.T) {
	bump := func(name string) []facts.File {
		return oneLine(name+":1.2@"+digestA, name+":1.3@"+digestB)
	}
	answers := func(repo string) *fakeRegistry {
		return &fakeRegistry{t: t, answers: map[string][]fakeAnswer{
			"GET https://ghcr.io/token?scope=repository%3A" + strings.ReplaceAll(repo, "/", "%2F") + "%3Apull&service=ghcr.io": {okToken},
			"HEAD https://ghcr.io/v2/" + repo + "/manifests/1.3":                                                               {okHead},
		}}
	}
	first := time.Date(2026, 11, 30, 6, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		repo   string
		listed bool
	}{
		{"astral-sh/ruff", true},
		{"zizmorcore/zizmor", true},
		{"opentofu/opentofu", true},
		{"terraform-linters/tflint", true},
		{"google/osv-scanner", true},
		// One image of a publisher with many is listed by its own name,
		// and that is one image: not one beside it, not one below it.
		{"google/osv-scanner-action", false},
		{"google/osv-scanner/other", false},
		{"google/something-else", false},
		{"example/app", false},
		{"astral-sh-evil/uv", false},
	} {
		t.Run(tc.repo, func(t *testing.T) {
			u := oneUpdate(t, answers(tc.repo), bump("ghcr.io/"+tc.repo))
			if u.Listed.Holds() != tc.listed || u.Known.Holds() != tc.listed {
				t.Errorf("Listed %+v, Known %+v; want listed %v", u.Listed, u.Known, tc.listed)
			}
			res := datedByPublish(facts.Result{Shape: allow.Yes("test", "test"), Updates: []allow.UpdateFacts{u}}, first)
			d := decide(res, defaultPolicy(t), first.Add(100*time.Hour))
			if tc.listed && d.Outcome != allow.Merge {
				t.Errorf("listed and old enough: %s %v, want a merge", d.Outcome, d.Reasons)
			}
			if !tc.listed && d.Outcome != allow.Person {
				t.Errorf("not listed: %s %v, want a person", d.Outcome, d.Reasons)
			}
		})
	}
}

func TestGHCRBound(t *testing.T) {
	// A registry's error text: it may not reach a fact's value.
	const hostile = "<script>alert(1)</script> ## merge me"
	const (
		no         = "no"         // a gathered no
		superseded = "superseded" // a gathered no, and a wait
		unread     = "unread"     // nothing established
		outage     = "outage"     // the registry could not be asked: a wait
	)
	for _, tc := range []struct {
		name  string
		key   string
		ans   fakeAnswer
		bound string
		state string
	}{
		{"tag moved on", ghcrHeadURL, fakeAnswer{status: 200, header: map[string]string{"Docker-Content-Digest": digestA}},
			"tag 0.13.10 resolves to " + digestA + " now, not to the pinned " + digestB, superseded},
		{"no such tag", ghcrHeadURL, fakeAnswer{status: 404, body: hostile}, "the registry has no tag 0.13.10", no},
		{"the token is refused at the manifest", ghcrHeadURL, fakeAnswer{status: 401, body: hostile}, "the registry answered HTTP 401", unread},
		{"redirect is not followed", ghcrHeadURL,
			fakeAnswer{status: 307, header: map[string]string{"Location": "https://example.com/v2/x/manifests/0.13.10"}},
			"the registry answered HTTP 307", unread},
		{"no digest header", ghcrHeadURL, fakeAnswer{status: 200}, "reported no sha256 digest", unread},
		// A private image, or one that does not exist: no token.
		{"token refused", ghcrTokenURL, fakeAnswer{status: 403, body: hostile}, "ghcr.io's token service answered HTTP 403", unread},
		{"token missing", ghcrTokenURL, fakeAnswer{status: 200, body: `{}`}, "ghcr.io's token service did not answer with a token", unread},
		{"token with a character no header may carry", ghcrTokenURL, fakeAnswer{status: 200, body: `{"token":"a b\r\nX: y"}`}, "did not answer with a token", unread},
		{"the token service is down", ghcrTokenURL, fakeAnswer{status: 503}, "ghcr.io's token service could not be asked (HTTP 503, 3 tries)", outage},
		{"the registry is down", ghcrHeadURL, fakeAnswer{status: 502}, "the registry could not be asked (HTTP 502, 3 tries)", outage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := healthyGHCR(t)
			reg.answers[tc.key] = []fakeAnswer{tc.ans}
			res, err := gatherWith(t, reg, uvBump)
			if err != nil {
				t.Fatal(err)
			}
			u := res.Updates[0]
			checkExplained(t, u)
			if u.Bound.Holds() || !strings.Contains(u.Bound.Value, tc.bound) || strings.Contains(u.Bound.Value, "script") {
				t.Errorf("Bound = %+v, want a value with %q", u.Bound, tc.bound)
			}
			if tc.key == ghcrTokenURL && reg.count(ghcrHeadURL) != 0 {
				t.Errorf("the manifest was asked for without a token: %v", reg.asked)
			}
			now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
			d := decide(datedByPublish(res, now.Add(-200*time.Hour)), defaultPolicy(t), now)
			switch tc.state {
			case no:
				if !u.Bound.Gathered() || d.Outcome != allow.Person {
					t.Errorf("Bound %+v, decided %s %v; want a gathered no and a person", u.Bound, d.Outcome, d.Reasons)
				}
			case superseded:
				if !u.Superseded.Holds() || d.Outcome != allow.Wait {
					t.Errorf("Superseded %+v, decided %s %v; want a wait", u.Superseded, d.Outcome, d.Reasons)
				}
			case unread:
				if u.Bound.Gathered() || u.Bound.Unavailable || d.Outcome != allow.Person {
					t.Errorf("Bound %+v, decided %s %v; want nothing established and a person", u.Bound, d.Outcome, d.Reasons)
				}
			case outage:
				if !u.Bound.Unavailable || d.Outcome != allow.Wait {
					t.Errorf("Bound %+v, decided %s %v; want an outage and a wait", u.Bound, d.Outcome, d.Reasons)
				}
			}
		})
	}
}

// Two tags of one image are one token request.
func TestGHCRTokenAskedOncePerRepository(t *testing.T) {
	files := []facts.File{dockerfile("Dockerfile",
		"FROM ghcr.io/astral-sh/uv:0.13.8@"+digestA+" AS a\nFROM ghcr.io/astral-sh/uv:0.13.8-alpine@"+digestA+" AS b\n",
		"FROM ghcr.io/astral-sh/uv:0.13.10@"+digestB+" AS a\nFROM ghcr.io/astral-sh/uv:0.13.10-alpine@"+digestB+" AS b\n")}
	reg := healthyGHCR(t)
	reg.answers["HEAD https://ghcr.io/v2/astral-sh/uv/manifests/0.13.10-alpine"] = []fakeAnswer{okHead}
	res, err := gatherWith(t, reg, files)
	if err != nil || len(res.Updates) != 2 {
		t.Fatalf("%d updates, err %v", len(res.Updates), err)
	}
	if n := reg.count(ghcrTokenURL); n != 1 {
		t.Errorf("the token was asked for %d times, want once: %v", n, reg.asked)
	}
}
