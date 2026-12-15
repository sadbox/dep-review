package land

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/sadbox/dep-review/internal/allow"
)

// siblingPR is a second open Dependabot pull request in the fake.
const siblingPR = 8

// withSibling makes the fake's repository have a second open Dependabot
// pull request whose comment by author remembers cache under fingerprint.
func withSibling(t *testing.T, f *fakeGitHub, author, fingerprint string, cache ...cached) {
	t.Helper()
	m := marker{Outcome: ActionWait, Head: headB, Fingerprint: fingerprint, Cache: cache}
	f.open = "[" + pullJSON(testPR, "open", headA, "main", "clean", false) + "," + pullJSON(siblingPR, "open", headB, "main", "clean", false) + "]"
	f.comments[siblingPR] = []*fakeComment{{100, author, m.String() + "\n### dep-review: waiting\n"}}
	if _, ok := parseMarker(f.comments[siblingPR][0].body); !ok {
		t.Fatal("the sibling's marker does not parse")
	}
}

// An event's run with no verdicts file (the review job did not run: every
// read was remembered) decides on what the gate's comment on another open
// Dependabot pull request remembers for the same content, and this pull
// request's comment then remembers it too (spec section 11, amendment
// 91). A veto there stands over this run's clean answer. A comment
// somebody else wrote, or one under another reviewer fingerprint, is not
// looked at.
func TestSiblingMemory(t *testing.T) {
	_, reviewer := defaults(t)
	veto := &allow.Veto{Category: "exfiltration", Quotes: []string{"remembered"}}

	t.Run("a clean read", func(t *testing.T) {
		f := newFake(t)
		withSibling(t, f, testBot, reviewer, cached{Key: keyA, Read: allow.ReadFull})
		res, err := publish(t, f.config(t0, nil), files(t, goodFacts(t), nil))
		if err != nil || res.Action != ActionMerged || f.count("PUT", "/merge") != 1 {
			t.Fatalf("%+v, %v: want a merge on the other pull request's verdict", res, err)
		}
		body := f.gateComment(testPR)
		m, ok := parseMarker(body)
		if !ok || !slices.ContainsFunc(m.Cache, func(c cached) bool { return c.Key == keyA && c.Veto == nil }) {
			t.Errorf("this pull request's comment does not remember the read: %+v", m.Cache)
		}
		// The read's source is the remembered answer, not a verdicts file
		// this run never had.
		if !strings.Contains(body, recalledSource) || strings.Contains(body, "the verdicts file") {
			t.Errorf("the comment does not name the remembered answer as the read's source:\n%s", body)
		}
	})
	t.Run("a veto, and this run says no veto", func(t *testing.T) {
		f := newFake(t)
		withSibling(t, f, testBot, reviewer, cached{Key: keyA, Read: allow.ReadFull, Veto: veto})
		res, err := publish(t, f.config(t0, nil), files(t, goodFacts(t), clean(t)))
		if err != nil || res.Action != ActionPerson || !slices.Contains(res.Decision.Reasons, allow.ReasonVeto) || f.count("PUT", "/merge") != 0 {
			t.Fatalf("%+v, %v: want a person for the remembered veto", res, err)
		}
		remembersVeto(t, f, "after the run", keyA)
	})
	t.Run("a veto, and this run has no verdicts file", func(t *testing.T) {
		f := newFake(t)
		withSibling(t, f, testBot, reviewer, cached{Key: keyA, Read: allow.ReadFull, Veto: veto})
		res, err := publish(t, f.config(t0, nil), files(t, goodFacts(t), nil))
		if err != nil || res.Action != ActionPerson || f.count("PUT", "/merge") != 0 {
			t.Fatalf("%+v, %v: want a person for the remembered veto", res, err)
		}
		if body := f.gateComment(testPR); strings.Contains(body, "the verdicts file") {
			t.Errorf("the comment names a verdicts file this run never had:\n%s", body)
		}
	})
	for _, tc := range []struct {
		name, author, fingerprint string
	}{
		{"somebody else's comment", "someone", reviewer},
		{"another reviewer fingerprint", testBot, strings.Repeat("0", 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t)
			withSibling(t, f, tc.author, tc.fingerprint, cached{Key: keyA, Read: allow.ReadFull})
			res, err := publish(t, f.config(t0, nil), files(t, goodFacts(t), nil))
			if err != nil || res.Action != ActionWait || res.Decision.Reasons[0] != allow.ReasonReadPending {
				t.Fatalf("%+v, %v: want a wait for the read", res, err)
			}
		})
	}
}

// The skip lists: the scheduled run's (Schedule) and the event's
// (RememberedKeys) name what any open Dependabot pull request's comment
// remembers, this one's or another's (spec section 11, amendment 91).
func TestRememberedKeys(t *testing.T) {
	_, reviewer := defaults(t)
	f := newFake(t)
	withSibling(t, f, testBot, reviewer, cached{Key: keyB, Read: allow.ReadFull})
	mine := marker{Outcome: ActionWait, Head: headA, Fingerprint: reviewer, Cache: []cached{{Key: keyA, Read: allow.ReadFull}}}
	f.comments[testPR] = []*fakeComment{{101, testBot, mine.String() + "\n### dep-review: waiting\n"}}
	cfg := f.config(t0, nil)

	keys, err := RememberedKeys(context.Background(), cfg)
	if want := []string{keyA, keyB}; err != nil || !slices.Equal(keys, sorted(want)) {
		t.Errorf("RememberedKeys: %v, %v, want %v", keys, err, sorted(want))
	}
	agenda, err := Schedule(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range agenda.Evaluate {
		if !slices.Contains(w.Answered, keyA) || !slices.Contains(w.Answered, keyB) {
			t.Errorf("#%d: answered %v, want both keys", w.Number, w.Answered)
		}
	}
	if len(agenda.Evaluate) != 2 {
		t.Errorf("%d pull requests to evaluate, want both", len(agenda.Evaluate))
	}
}

func sorted(s []string) []string {
	s = slices.Clone(s)
	slices.Sort(s)
	return s
}
