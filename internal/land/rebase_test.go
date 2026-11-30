package land

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sadbox/dep-review/internal/allow"
	"github.com/sadbox/dep-review/internal/gh"
	"github.com/sadbox/dep-review/internal/wire"
)

// Spec section 11, amendment 84: a merge the gate holds because the
// default branch changed one of the pull request's files is one Dependabot
// rebuilds by itself only when the two changes conflict. Where the
// repository gives the gate a user's token for it, the gate asks: one
// comment, once for a head, from that token and never from the app.

// rebases is a Rebaser that records what it was asked.
type rebases struct {
	asked []string
	err   error
}

func (r *rebases) AskRebase(_ context.Context, repo string, number int) error {
	if r.err != nil {
		return r.err
	}
	r.asked = append(r.asked, fmt.Sprintf("%s#%d", repo, number))
	return nil
}

// heldRun publishes a pull request at head whose merge is held for go.sum.
func heldRun(t *testing.T, f *fakeGitHub, now time.Time, head string, n Notifier, r Rebaser, security bool) (Result, error) {
	t.Helper()
	f.compare = compared(1, named("go.sum")...)
	facts := goodFacts(t)
	facts.GatheredAt = now.Add(-time.Minute)
	if security {
		u := goodUpdate("example.com/m")
		u.SecurityFix = allow.Yes("GHSA-xxxx-xxxx-xxxx is fixed in v1.3.0", "advisories")
		facts.Facts.Updates[0] = wire.NewUpdate(u, facts.Facts.Updates[0].Prepared)
	}
	moveTo(f, &facts, head)
	cfg := f.config(now, n)
	if r != nil { // a nil *rebases in the interface would not be nil
		cfg.Rebaser = r
	}
	return publish(t, cfg, files(t, facts, clean(t)))
}

func TestHeldMergeAsksDependabotToRebase(t *testing.T) {
	want := fmt.Sprintf("%s#%d", testRepo, testPR)
	asked := func(body string) bool {
		return strings.Contains(body, "The gate has asked Dependabot to rebase this pull request")
	}

	t.Run("once for a head, and again for the next", func(t *testing.T) {
		f, r := newFake(t), &rebases{}
		for i, step := range []struct {
			after time.Duration
			head  string
			asks  int // in all, after this run
		}{
			{0, headA, 1},
			{30 * time.Minute, headA, 1},
			{5 * time.Hour, headA, 1},
			// Dependabot rebuilt it, and the default branch moved again.
			{6 * time.Hour, headB, 2},
			{7 * time.Hour, headB, 2},
		} {
			res, err := heldRun(t, f, t0.Add(step.after), step.head, &recorder{}, r, false)
			if err != nil || res.Action != ActionWait || !res.Held {
				t.Fatalf("run %d: %+v, %v", i, res, err)
			}
			if len(r.asked) != step.asks || r.asked[len(r.asked)-1] != want {
				t.Fatalf("run %d: asked %q, want %d asks for %s", i, r.asked, step.asks, want)
			}
			body := f.gateComment(testPR)
			if !asked(body) {
				t.Errorf("run %d: the comment does not say Dependabot was asked:\n%s", i, body)
			}
			// The gate app's own comment never holds the command, or any
			// other text Dependabot or GitHub would act on.
			if visible := body[strings.Index(body, "\n"):]; strings.Contains(visible, "@") {
				t.Errorf("run %d: the comment says \"@\":\n%s", i, body)
			}
			m, ok := parseMarker(body)
			if !ok || len(m.AskedRebase) != step.asks || m.AskedRebase[len(m.AskedRebase)-1] != step.head {
				t.Errorf("run %d: marker asked_rebase %q (parsed %t)", i, m.AskedRebase, ok)
			}
			if s := f.statuses(step.head); !strings.HasPrefix(s[len(s)-1], "pending: waiting (base_changed), at most until ") {
				t.Errorf("run %d: statuses %q: the ask must not change the decision", i, s)
			}
		}
		// The only requests made of GitHub with the app's token are the
		// gate's own: none of them carries the command.
		for _, c := range f.calls {
			if strings.Contains(c.body, rebaseCommand) {
				t.Errorf("the app's client sent the command: %s %s", c.method, c.path)
			}
		}
	})

	t.Run("no token: nobody is asked, and nothing is remembered", func(t *testing.T) {
		f := newFake(t)
		res, err := heldRun(t, f, t0, headA, &recorder{}, nil, false)
		if err != nil || !res.Held {
			t.Fatalf("%+v, %v", res, err)
		}
		body := f.gateComment(testPR)
		if asked(body) || !strings.Contains(body, "The gate did not ask Dependabot for this head") {
			t.Errorf("the comment:\n%s", body)
		}
		if m, ok := parseMarker(body); !ok || len(m.AskedRebase) != 0 {
			t.Errorf("marker asked_rebase %q (parsed %t), want none", m.AskedRebase, ok)
		}
		// A repository that is given a token later asks then, for the
		// same head.
		r := &rebases{}
		if _, err := heldRun(t, f, t0.Add(time.Hour), headA, &recorder{}, r, false); err != nil || len(r.asked) != 1 {
			t.Errorf("with a token an hour later: asked %q, %v", r.asked, err)
		}
	})

	t.Run("an ask that fails is an error after everything is written, and is tried again", func(t *testing.T) {
		f := newFake(t)
		r := &rebases{err: errors.New("401 Bad credentials")}
		res, err := heldRun(t, f, t0, headA, &recorder{}, r, false)
		if err == nil || !strings.Contains(err.Error(), "ask Dependabot to rebase") {
			t.Fatalf("error %v, want the failed ask", err)
		}
		if res.Action != ActionWait || !res.Held {
			t.Errorf("result %+v: a failed ask must not lose the decision", res)
		}
		body := f.gateComment(testPR)
		if body == "" || asked(body) || !strings.Contains(body, "The gate did not ask Dependabot for this head") {
			t.Errorf("the comment:\n%s", body)
		}
		if s := f.statuses(headA); len(s) == 0 || !strings.HasPrefix(s[len(s)-1], "pending: waiting (base_changed)") {
			t.Errorf("statuses %q", s)
		}
		if m, ok := parseMarker(body); !ok || len(m.AskedRebase) != 0 {
			t.Errorf("marker asked_rebase %q (parsed %t): a failed ask is not remembered", m.AskedRebase, ok)
		}
		r.err = nil
		if _, err := heldRun(t, f, t0.Add(time.Hour), headA, &recorder{}, r, false); err != nil || len(r.asked) != 1 {
			t.Errorf("the next run: asked %q, %v", r.asked, err)
		}
	})

	t.Run("the owner's notification says the gate asked", func(t *testing.T) {
		f, r, rec := newFake(t), &rebases{}, &recorder{}
		// A security fix is told at once.
		if _, err := heldRun(t, f, t0, headA, rec, r, true); err != nil {
			t.Fatal(err)
		}
		if len(rec.got) != 1 || !strings.Contains(rec.got[0].Body, "The gate has asked Dependabot to rebase it, once for this head.") ||
			!strings.Contains(rec.got[0].Body, "comment `"+rebaseCommand+"` on the pull request yourself") {
			t.Errorf("notifications %+v", rec.got)
		}
		// Without a token it says what it said before.
		f, rec = newFake(t), &recorder{}
		if _, err := heldRun(t, f, t0, headA, rec, nil, true); err != nil {
			t.Fatal(err)
		}
		if len(rec.got) != 1 || strings.Contains(rec.got[0].Body, "has asked") ||
			!strings.Contains(rec.got[0].Body, "To have Dependabot rebuild it, comment `"+rebaseCommand+"` on the pull request") {
			t.Errorf("notifications without a token %+v", rec.got)
		}
	})

	t.Run("a merge that is not held asks nobody", func(t *testing.T) {
		f, r := newFake(t), &rebases{}
		facts := goodFacts(t)
		cfg := f.config(t0, &recorder{})
		cfg.Rebaser = r
		res, err := publish(t, cfg, files(t, facts, clean(t)))
		if err != nil || res.Action != ActionMerged || len(r.asked) != 0 {
			t.Errorf("%+v, %v, asked %q", res, err, r.asked)
		}
	})

	t.Run("at the wait deadline it is a person's and nobody is asked", func(t *testing.T) {
		f, r := newFake(t), &rebases{}
		now := t0.Add(7 * 24 * time.Hour)
		f.compare = compared(1, named("go.sum")...)
		facts := goodFacts(t)
		facts.GatheredAt = now.Add(-time.Minute)
		cfg := f.config(now, &recorder{})
		cfg.Scheduled, cfg.Rebaser = true, r
		res, err := publish(t, cfg, files(t, facts, clean(t)))
		if err != nil || res.Action != ActionPerson || len(r.asked) != 0 {
			t.Errorf("%+v, %v, asked %q", res, err, r.asked)
		}
	})
}

// The one request made with the user's token: a POST of the constant
// command to the pull request's comments, and nothing else.
func TestUserRebaser(t *testing.T) {
	type request struct{ method, path, auth, body string }
	var got []request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, request{r.Method, r.URL.Path, r.Header.Get("Authorization"), string(b)})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":1}`)
	}))
	defer srv.Close()

	r := NewUserRebaser("a-users-token")
	r.GitHub.BaseURL, r.GitHub.MaxRetries = srv.URL+"/", 0
	if err := r.AskRebase(context.Background(), "o/r", 7); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("%d requests, want one: %+v", len(got), got)
	}
	var body map[string]string
	if err := json.Unmarshal([]byte(got[0].body), &body); err != nil {
		t.Fatalf("body %q: %v", got[0].body, err)
	}
	if got[0].method != http.MethodPost || got[0].path != "/repos/o/r/issues/7/comments" || got[0].auth != "Bearer a-users-token" ||
		!reflect.DeepEqual(body, map[string]string{"body": "@dependabot rebase"}) {
		t.Errorf("request %+v, body %v", got[0], body)
	}

	// Nothing is asked for what is not a pull request of a repository.
	for _, bad := range []struct {
		repo   string
		number int
	}{{"o/r/../x", 7}, {"o", 7}, {"", 7}, {"o/r", 0}, {"o/r", -1}} {
		if err := r.AskRebase(context.Background(), bad.repo, bad.number); err == nil {
			t.Errorf("%q#%d: no error", bad.repo, bad.number)
		}
	}
	if len(got) != 1 {
		t.Errorf("%d requests after the refused ones, want still one", len(got))
	}
	if err := (*UserRebaser)(nil).AskRebase(context.Background(), "o/r", 7); err == nil {
		t.Error("a nil rebaser: no error")
	}

	// GitHub's refusal of the token is the ask's error.
	refuse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"message":"Bad credentials"}`)
	}))
	defer refuse.Close()
	r.GitHub.BaseURL = refuse.URL + "/"
	if err := r.AskRebase(context.Background(), "o/r", 7); gh.StatusCode(err) != http.StatusUnauthorized {
		t.Errorf("a refused token: %v", err)
	}
}

// The marker remembers the heads asked for like the heads notified for:
// carried over, capped, and commit IDs only. One written before the gate
// asked has no such member and is read as it was.
func TestMarkerAskedRebase(t *testing.T) {
	old := marker{Outcome: ActionWait, Head: headA, AskedRebase: []string{headA}}
	if next := old.next(ActionWait, headB); !reflect.DeepEqual(next.AskedRebase, []string{headA}) {
		t.Errorf("next: asked_rebase %q, want it carried over", next.AskedRebase)
	}
	if _, ok := parseMarker(old.String()); !ok {
		t.Error("a marker with asked_rebase does not parse")
	}
	bad := old
	bad.AskedRebase = []string{"not-a-commit"}
	if _, ok := parseMarker(bad.String()); ok {
		t.Error("a marker whose asked_rebase is not commit IDs parses")
	}
	bad.AskedRebase = nil
	for range maxNotified + 1 {
		bad.AskedRebase = append(bad.AskedRebase, headA)
	}
	if _, ok := parseMarker(bad.String()); ok {
		t.Error("a marker with more asked heads than the cap parses")
	}

	// The list is capped as it grows.
	var asked []string
	r := &rebases{}
	cfg := Config{Repo: testRepo, Rebaser: r}
	for i := range maxNotified + 5 {
		head := fmt.Sprintf("%040x", i+1)
		if err := askRebaseOnce(context.Background(), cfg, &asked, testPR, head); err != nil {
			t.Fatal(err)
		}
	}
	if len(asked) != maxNotified || len(r.asked) != maxNotified+5 || asked[len(asked)-1] != fmt.Sprintf("%040x", maxNotified+5) {
		t.Errorf("%d heads remembered of %d asked, last %q", len(asked), len(r.asked), asked[len(asked)-1])
	}
}
