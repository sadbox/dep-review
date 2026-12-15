package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sadbox/dep-review/internal/allow"
	"github.com/sadbox/dep-review/internal/gather"
	"github.com/sadbox/dep-review/internal/gh"
	"github.com/sadbox/dep-review/internal/land"
	"github.com/sadbox/dep-review/internal/model"
	"github.com/sadbox/dep-review/internal/wire"
)

const (
	testHead = "1111111111111111111111111111111111111111"
	testKey  = "2222222222222222222222222222222222222222222222222222222222222222"
)

// testGathered is when goodFacts were gathered. The publish job of these
// tests decides a minute later (fakeAPI.config).
var testGathered = time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC)

// The repository and the app come from the job's environment, and only
// in the shapes the gate puts into URLs and logins.
func TestLandConfig(t *testing.T) {
	c := gh.New("token")
	t.Setenv("GITHUB_REPOSITORY", "o/r")
	// Not read: the links the gate writes are github.com's.
	t.Setenv("GITHUB_SERVER_URL", "https://github.example/)[x](https://evil.example")
	t.Setenv("GITHUB_RUN_ID", "42")
	cfg, err := landConfig(c, "dep-review-gate")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GitHub != c || cfg.Repo != "o/r" || cfg.BotLogin != "dep-review-gate[bot]" ||
		cfg.RunURL != "https://github.com/o/r/actions/runs/42" || cfg.Notifier != nil {
		t.Errorf("config %+v", cfg)
	}

	// A value of another shape is left out, not escaped.
	t.Setenv("GITHUB_RUN_ID", "42/../../x")
	cfg, err = landConfig(c, "gate")
	if err != nil || cfg.RunURL != "" {
		t.Errorf("config %+v, %v", cfg, err)
	}

	for _, slug := range []string{"", "Gate", "gate[bot]", "a b", "-gate", "gate/../x", strings.Repeat("a", 64)} {
		if _, err := landConfig(c, slug); err == nil {
			t.Errorf("slug %q accepted", slug)
		}
	}
	// The fetch job does not look at the gate's comment and is not told
	// who the gate app is: the same configuration without a login, which
	// internal/land decides nothing with.
	t.Setenv("GITHUB_RUN_ID", "42")
	cfg, err = repoConfig(c)
	if err != nil || cfg.GitHub != c || cfg.Repo != "o/r" || cfg.BotLogin != "" || cfg.RunURL != "https://github.com/o/r/actions/runs/42" {
		t.Errorf("config %+v, %v", cfg, err)
	}

	t.Setenv("GITHUB_REPOSITORY", "o/r/../x")
	if _, err := landConfig(c, "gate"); err == nil {
		t.Error("a repository that is not owner/name accepted")
	}
	if _, err := repoConfig(c); err == nil {
		t.Error("a repository that is not owner/name accepted without a slug")
	}
}

// goodFacts is a facts file about pull request 7 of o/r at testHead with
// one prepared read.
func goodFacts() wire.Facts {
	yes := allow.Yes("ok", "test")
	no := allow.No("no", "test")
	chunk := wire.NewChunkFile(0, 0, "text")
	return wire.Facts{
		Version:     wire.Version,
		PullRequest: wire.PullRequest{Repo: "o/r", Number: 7, Head: testHead},
		GatheredAt:  testGathered,
		Facts: wire.PRFacts{
			Ecosystem: allow.GoModules, Identity: yes, Shape: yes, ChecksConfigured: yes,
			Updates: []wire.Update{{
				Name: "example.com/m", From: "v1.0.0", To: "v1.0.1",
				Known: yes, Listed: no, NewName: no, Increase: yes, Major: no, Bound: yes, Clean: yes, NoRegress: yes, SecurityFix: no, Superseded: no,
				FirstSeen: allow.At(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), "test"),
				Prepared:  wire.Read{Status: wire.Prepared, Key: testKey, State: allow.ReadFull, Chunks: []wire.ChunkFile{chunk}},
			}},
		},
	}
}

func writeFacts(t *testing.T, path string, f wire.Facts) {
	t.Helper()
	b, err := wire.EncodeFacts(f)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, string(b))
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fetch's lookup for the skip list: none without a prepared read, and a
// lookup that fails is an empty list, not a failed job.
func TestSkipHint(t *testing.T) {
	calls := 0
	lookup := func(err error) func(context.Context) ([]string, error) {
		return func(context.Context) ([]string, error) {
			calls++
			if err != nil {
				return []string{testKey}, err
			}
			return []string{testKey}, nil
		}
	}
	nothing := goodFacts()
	nothing.Facts.Updates[0].Prepared = wire.Read{Status: wire.Nothing}
	if got := skipHint(context.Background(), nothing, lookup(nil)); got != nil || calls != 0 {
		t.Errorf("no prepared read: %v after %d lookups, want nothing and none", got, calls)
	}
	if got := skipHint(context.Background(), goodFacts(), lookup(errors.New("503"))); got != nil || calls != 1 {
		t.Errorf("a failed lookup: %v after %d lookups, want an empty list after one", got, calls)
	}
	if got := skipHint(context.Background(), goodFacts(), lookup(nil)); !slices.Equal(got, []string{testKey}) {
		t.Errorf("a lookup: %v, want its keys", got)
	}
}

// The event's skip list, as fetch writes it: every prepared read whose
// key a gate's comment remembers is skipped, and the review job has
// something to do only when a prepared read is left (spec section 11,
// amendment 91). An entry says nothing was read.
func TestFetchSkipList(t *testing.T) {
	_, fingerprint := reviewerSettings(t)
	for _, tc := range []struct {
		name       string
		remembered []string
		change     func(*wire.Facts)
		ask        bool
		skipped    int
	}{
		{name: "nothing remembered", ask: true},
		{name: "the read remembered", remembered: []string{testKey}, skipped: 1},
		{name: "another read remembered", remembered: []string{strings.Repeat("5", 64)}, ask: true},
		{name: "nothing to read", change: func(f *wire.Facts) { f.Facts.Updates[0].Prepared = wire.Read{Status: wire.Nothing} }},
		{name: "no updates", change: func(f *wire.Facts) { f.Facts.Updates = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := goodFacts()
			if tc.change != nil {
				tc.change(&f)
			}
			dir := t.TempDir()
			ask, err := writeSkipList(dir, land.Reevaluation{Number: 7, Answered: tc.remembered, Ask: true}, f, fingerprint)
			if err != nil || ask != tc.ask {
				t.Fatalf("ask %t, %v, want %t", ask, err, tc.ask)
			}
			b, err := os.ReadFile(filepath.Join(dir, wire.AnsweredFile))
			if err != nil {
				t.Fatal(err)
			}
			skip, err := wire.DecodeVerdicts(b)
			if err != nil || len(skip.Verdicts) != tc.skipped {
				t.Fatalf("skip list %+v, %v, want %d entries", skip, err, tc.skipped)
			}
			for _, v := range skip.Verdicts {
				if v.Read != allow.ReadNone || v.Veto != nil || v.Fingerprint != fingerprint {
					t.Errorf("an entry says more than to skip: %+v", v)
				}
			}
		})
	}
}

func TestCheckFacts(t *testing.T) {
	class := model.Classification{Repo: "o/r", PR: 7, HeadSHA: testHead, Kind: model.KindDependabot}
	for _, tt := range []struct {
		name  string
		class func(c *model.Classification)
		facts func(f *wire.Facts)
		want  string // part of the error; "" for none
	}{
		{name: "the same pull request"},
		{name: "another pull request", facts: func(f *wire.Facts) { f.PullRequest.Number = 8 }, want: "classify looked at"},
		{name: "another head", facts: func(f *wire.Facts) { f.PullRequest.Head = strings.Repeat("4", 40) }, want: "classify looked at"},
		{name: "another repository", facts: func(f *wire.Facts) { f.PullRequest.Repo = "o/other" }, want: "classify looked at"},
		{name: "unverified, and the facts say so",
			class: func(c *model.Classification) { c.Kind = model.KindDependabotUnverified },
			facts: func(f *wire.Facts) { f.Facts.Identity = allow.No("pushed by a person", "classify") }},
		{name: "unverified, and the facts say Dependabot's alone",
			class: func(c *model.Classification) { c.Kind = model.KindDependabotUnverified },
			want:  "classify said"},
		{name: "pending, and the facts say it waits",
			class: func(c *model.Classification) { c.Kind = model.KindPending },
			facts: func(f *wire.Facts) { f.Facts.Identity = allow.Unavailable("the log lags", "classify") }},
		{name: "pending, and the facts say Dependabot's alone",
			class: func(c *model.Classification) { c.Kind = model.KindPending },
			want:  "classify said"},
		// A pending classification names the branch's ecosystem, and the
		// facts are held to it like a verified one's.
		{name: "pending, and the facts are for another ecosystem",
			class: func(c *model.Classification) { c.Kind, c.Ecosystem = model.KindPending, model.GoModules },
			facts: func(f *wire.Facts) {
				f.Facts.Identity = allow.Unavailable("the log lags", "classify")
				f.Facts.Ecosystem = allow.Docker
			},
			want: "classify named"},
		{name: "a kind the gate does nothing for",
			class: func(c *model.Classification) { c.Kind = model.KindOther },
			want:  "classify said"},
		{name: "the ecosystem classify named", class: func(c *model.Classification) { c.Ecosystem = model.GoModules }},
		{name: "npm, in the gate's word for it",
			class: func(c *model.Classification) { c.Ecosystem = model.NPM },
			facts: func(f *wire.Facts) { f.Facts.Ecosystem = allow.NPM }},
		{name: "npm, in Dependabot's word for it",
			class: func(c *model.Classification) { c.Ecosystem = model.NPM },
			facts: func(f *wire.Facts) { f.Facts.Ecosystem = string(model.NPM) },
			want:  "classify named"},
		{name: "an image, by the facts alone",
			class: func(c *model.Classification) { c.Ecosystem = model.GoModules },
			facts: func(f *wire.Facts) { f.Facts.Ecosystem = allow.Docker },
			want:  "classify named"},
		{name: "a rule, where classify named an ecosystem without one",
			class: func(c *model.Classification) { c.Ecosystem = model.UV },
			want:  "classify named"},
		{name: "no ecosystem, where classify named one",
			class: func(c *model.Classification) { c.Ecosystem = model.Docker },
			facts: func(f *wire.Facts) { f.Facts.Ecosystem = "" },
			want:  "classify named"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, f := class, goodFacts()
			if tt.class != nil {
				tt.class(&c)
			}
			if tt.facts != nil {
				tt.facts(&f)
			}
			err := checkFacts(c, f)
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

// checkFacts has the gate's name for each of Dependabot's ecosystems as
// the fetch job writes it: what gather.Fetch puts in a facts file for a
// classification passes, for every ecosystem classify can name.
func TestCheckFactsNamesEcosystemsAsFetchDoes(t *testing.T) {
	for _, eco := range []model.Ecosystem{model.GoModules, model.NPM, model.GitHubActions, model.Docker, model.UV, model.GitSubmodule} {
		// Unverified, so that fetch asks nobody and writes the file.
		class := model.Classification{Repo: "o/r", PR: 7, HeadSHA: testHead, Kind: model.KindDependabotUnverified, Reason: "test", Ecosystem: eco}
		facts, err := gather.Fetch{Class: class}.Run(t.Context(), filepath.Join(t.TempDir(), "out"))
		if err != nil {
			t.Fatalf("%s: %v", eco, err)
		}
		if err := checkFacts(class, facts); err != nil {
			t.Errorf("%s: fetch wrote ecosystem %q: %v", eco, facts.Facts.Ecosystem, err)
		}
	}
}

// classify's answer is read as classify writes it and in no other
// spelling.
func TestReadClassification(t *testing.T) {
	dir := t.TempDir()
	if _, err := readClassification(filepath.Join(dir, "none.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing classification: %v", err)
	}
	want := model.Classification{Repo: "o/r", PR: 7, HeadSHA: testHead, BaseSHA: testHead, Kind: model.KindDependabot, Reason: "ok", Ecosystem: model.NPM}
	b, err := json.MarshalIndent(want, "", "  ") // as runClassify writes it
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "classification.json")
	writeFile(t, path, string(b))
	if got, err := readClassification(path); err != nil || got != want {
		t.Errorf("classify's file: %+v, %v", got, err)
	}
	for name, body := range map[string]string{
		"a key classify does not write": `{"repo":"o/r","pr":7,"kind":"dependabot","merge":true}`,
		"a key in another case":         `{"repo":"o/r","pr":7,"Kind":"dependabot"}`,
		"a key twice":                   `{"repo":"o/r","pr":7,"kind":"other","kind":"dependabot"}`,
		"a second value":                `{"repo":"o/r","pr":7,"kind":"dependabot"} {}`,
	} {
		writeFile(t, path, body)
		if got, err := readClassification(path); err == nil {
			t.Errorf("%s: read as %+v", name, got)
		}
	}
}

// A repository has no settings file (spec section 11, amendment 56), so
// nothing a caller copies may say that it has: no example of one, and no
// mention of one in the examples or the README.
func TestNoRepositorySettingsFile(t *testing.T) {
	const name = "dep-review.json"
	if _, err := os.Stat("../../examples/" + name); err == nil {
		t.Errorf("examples/%s exists: the gate reads no such file", name)
	}
	paths, err := filepath.Glob("../../examples/*")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range append(paths, "../../README.md") {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), name) {
			t.Errorf("%s names %s, which the gate does not read", path, name)
		}
	}
}
