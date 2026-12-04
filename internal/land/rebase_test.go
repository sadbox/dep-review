package land

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sadbox/dep-review/internal/allow"
	"github.com/sadbox/dep-review/internal/gh"
	"github.com/sadbox/dep-review/internal/wire"
)

// Spec section 11, amendments 84 and 85: a merge the gate holds because
// the default branch changed one of the pull request's files is one
// Dependabot rebuilds by itself only when the two changes conflict. Where
// the repository gives the gate a user's token for it, the gate asks: a
// comment from that token and never from the app, at the first run that
// holds a head, and again while the head stays, up to three times as the
// hold lasts, since Dependabot does not take every command.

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

	t.Run("at once, again as the hold lasts, three times for a head, and anew for the next", func(t *testing.T) {
		f, r := newFake(t), &rebases{}
		for i, step := range []struct {
			after time.Duration
			head  string
			asks  int // in all, after this run
		}{
			{0, headA, 1},
			// Minutes later (a manual run, a re-run): Dependabot may still
			// be rebuilding, and is not asked twice.
			{5 * time.Minute, headA, 1},
			{59 * time.Minute, headA, 1},
			// The hold is an hour old and the head stayed: the command was
			// lost, or Dependabot will not rebuild this one.
			{time.Hour, headA, 2},
			{90 * time.Minute, headA, 2},
			{2 * time.Hour, headA, 3},
			// Never a fourth.
			{3 * time.Hour, headA, 3},
			{50 * time.Hour, headA, 3},
			// Dependabot rebuilt it, and the default branch moved again: a
			// new head, a new hold.
			{51 * time.Hour, headB, 4},
			{51*time.Hour + 30*time.Minute, headB, 4},
			{52 * time.Hour, headB, 5},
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
		// The comment promises no ask and no second look: there is none.
		body := f.gateComment(testPR)
		if !strings.Contains(body, "The gate asks nobody once the deadline has passed, and does not look at this head again.") ||
			strings.Contains(body, "next run tries again") || strings.Contains(body, "has asked Dependabot") {
			t.Errorf("the comment at the deadline:\n%s", body)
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
		!reflect.DeepEqual(body, map[string]string{"body": "@dependabot recreate"}) {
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

	// The list is capped as it grows, and the caller's is not written to.
	var asked []string
	for i := range maxNotified + 5 {
		before := asked
		asked = remembered(asked, fmt.Sprintf("%040x", i+1))
		if len(before) > 0 && &before[0] == &asked[0] {
			t.Fatal("remembered wrote to the list it was given")
		}
	}
	if len(asked) != maxNotified || asked[len(asked)-1] != fmt.Sprintf("%040x", maxNotified+5) {
		t.Errorf("%d heads remembered, last %q", len(asked), asked[len(asked)-1])
	}

	// A marker for a pull request nobody was asked about has no such
	// member, so a build from before the amendment still reads it.
	none := marker{Outcome: ActionWait, Head: headA}
	payload := strings.TrimSuffix(strings.TrimPrefix(none.String(), "<!-- dep-review:v2 "), " -->")
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil || strings.Contains(string(raw), "asked_rebase") {
		t.Errorf("a marker with nobody asked: %s (%v)", raw, err)
	}
	if got, ok := parseMarker(none.String()); !ok || got.AskedRebase != nil {
		t.Errorf("read back asked_rebase %q (parsed %t), want none", got.AskedRebase, ok)
	}
	raw, _ = base64.RawURLEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(old.String(), "<!-- dep-review:v2 "), " -->"))
	if !strings.Contains(string(raw), `"asked_rebase":["`+headA+`"]`) {
		t.Errorf("a marker with a head asked for: %s", raw)
	}
}

// The command names a pull request, not a commit. When the pull request
// is no longer what the evaluation read (Dependabot rebuilt it, it was
// closed, its base was changed), nobody is asked: the head that is there
// now has a run of its own.
func TestRebaseIsNotAskedForAPullRequestThatChanged(t *testing.T) {
	for name, now := range map[string]string{
		"the head moved":       pullJSON(testPR, "open", headB, "main", "clean", false),
		"it was closed":        pullJSON(testPR, "closed", headA, "main", "clean", false),
		"its base was changed": pullJSON(testPR, "open", headA, "release", "clean", false),
		// The pull request still targets main, and main is no longer the
		// repository's default branch.
		"the default branch was changed": strings.Replace(pullJSON(testPR, "open", headA, "main", "clean", false),
			`"default_branch":"main"`, `"default_branch":"trunk"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			f, r := newFake(t), &rebases{}
			f.compare = compared(1, named("go.sum")...)
			facts := goodFacts(t)
			dir := files(t, facts, clean(t))
			cfg := f.config(t0, &recorder{})
			cfg.Rebaser = r
			ev, err := Decide(context.Background(), cfg, filepath.Join(dir, wire.FactsFile), filepath.Join(dir, wire.VerdictsFile))
			if err != nil {
				t.Fatal(err)
			}
			// Between the evaluation and the ask.
			f.pulls = []string{now}
			res, err := Act(context.Background(), cfg, ev)
			if err != nil || !res.Held {
				t.Fatalf("%+v, %v", res, err)
			}
			if len(r.asked) != 0 {
				t.Errorf("asked %q for a pull request that changed", r.asked)
			}
			if m, ok := parseMarker(f.gateComment(testPR)); !ok || len(m.AskedRebase) != 0 {
				t.Errorf("marker asked_rebase %q (parsed %t), want none", m.AskedRebase, ok)
			}
		})
	}

	// A pull request that cannot be read again is not asked about, and
	// that is an error like an ask that failed.
	f, r := newFake(t), &rebases{}
	f.compare = compared(1, named("go.sum")...)
	dir := files(t, goodFacts(t), clean(t))
	cfg := f.config(t0, &recorder{})
	cfg.Rebaser = r
	ev, err := Decide(context.Background(), cfg, filepath.Join(dir, wire.FactsFile), filepath.Join(dir, wire.VerdictsFile))
	if err != nil {
		t.Fatal(err)
	}
	f.pulls = []string{`{"number":`}
	if _, err := Act(context.Background(), cfg, ev); err == nil || !strings.Contains(err.Error(), "could not be read again") || len(r.asked) != 0 {
		t.Errorf("error %v, asked %q", err, r.asked)
	}

	// So is an answer that does not say what the default branch is: that
	// confirms no change, and is not a quiet skip. The decision and the
	// comment are written all the same.
	for name, now := range map[string]string{
		"no default branch in the answer": strings.Replace(pullJSON(testPR, "open", headA, "main", "clean", false), `,"default_branch":"main"`, "", 1),
		"another base repository":         strings.Replace(pullJSON(testPR, "open", headA, "main", "clean", false), `"base":{"ref":"main","repo":{"full_name":"o/r"`, `"base":{"ref":"main","repo":{"full_name":"x/y"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			f, r := newFake(t), &rebases{}
			f.compare = compared(1, named("go.sum")...)
			dir := files(t, goodFacts(t), clean(t))
			cfg := f.config(t0, &recorder{})
			cfg.Rebaser = r
			ev, err := Decide(context.Background(), cfg, filepath.Join(dir, wire.FactsFile), filepath.Join(dir, wire.VerdictsFile))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(now, `"head"`) || strings.Contains(now, `"full_name":"o/r","default_branch":"main"`) {
				t.Fatalf("the answer was not changed: %s", now)
			}
			f.pulls = []string{now}
			res, err := Act(context.Background(), cfg, ev)
			if err == nil || !strings.Contains(err.Error(), "could not be read again") || len(r.asked) != 0 {
				t.Errorf("error %v, asked %q", err, r.asked)
			}
			if res.Action != ActionWait || !res.Held || f.gateComment(testPR) == "" {
				t.Errorf("result %+v: the decision and the comment must still be written", res)
			}
		})
	}
}

// A head that was asked for and stayed is a person's at the deadline:
// nobody is asked then, and the comment says how many times it was asked
// and promises no more.
func TestHeldToTheDeadlineAfterAnAsk(t *testing.T) {
	for _, tc := range []struct {
		runs  []time.Duration // the runs that held it, before the deadline
		times string
	}{
		{[]time.Duration{0}, "once"},
		{[]time.Duration{0, time.Hour, 2 * time.Hour, 3 * time.Hour}, "3 times"},
	} {
		t.Run(tc.times, func(t *testing.T) { heldToTheDeadline(t, tc.runs, tc.times) })
	}
}

func heldToTheDeadline(t *testing.T, runs []time.Duration, times string) {
	f, r := newFake(t), &rebases{}
	for _, after := range runs {
		if res, err := heldRun(t, f, t0.Add(after), headA, &recorder{}, r, false); err != nil || res.Action != ActionWait {
			t.Fatalf("the run at %s: %+v, %v", after, res, err)
		}
	}
	asks := min(len(runs), maxRebaseAsks)
	if len(r.asked) != asks {
		t.Fatalf("asked %q before the deadline, want %d asks", r.asked, asks)
	}
	now := t0.Add(7 * 24 * time.Hour)
	f.compare = compared(1, named("go.sum")...)
	facts := goodFacts(t)
	facts.GatheredAt = now.Add(-time.Minute)
	cfg := f.config(now, &recorder{})
	cfg.Scheduled, cfg.Rebaser = true, r
	res, err := publish(t, cfg, files(t, facts, clean(t)))
	if err != nil || res.Action != ActionPerson || res.Decision.Reasons[0] != allow.ReasonBaseChangedDeadline {
		t.Fatalf("at the deadline: %+v, %v", res, err)
	}
	if len(r.asked) != asks {
		t.Errorf("asked %d times in all, want %d: nobody is asked at the deadline", len(r.asked), asks)
	}
	body := f.gateComment(testPR)
	if !strings.Contains(body, "The gate asked Dependabot to rebase this pull request "+times+", and this head stayed.") ||
		!strings.Contains(body, "The gate does not look at this head again.") ||
		strings.Contains(body, "next run tries again") || strings.Contains(body, "The gate has asked") {
		t.Errorf("the comment at the deadline:\n%s", body)
	}
	if visible := body[strings.Index(body, "\n"):]; strings.Contains(visible, "@") {
		t.Errorf("the comment says \"@\":\n%s", body)
	}
}

// A comment write that comes back as an error may have been saved. The
// ask is then remembered in the comment that is there, which is never put
// back as it was before.
func TestRebaseAskDoesNotUndoASavedComment(t *testing.T) {
	f, r := newFake(t), &rebases{}
	if _, err := heldRun(t, f, t0, headA, &recorder{}, nil, false); err != nil {
		t.Fatal(err)
	}
	// The app's next comment write is saved, and answered 502.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodPatch && strings.HasPrefix(req.URL.Path, "/repos/o/r/issues/comments/") && r.err == nil && len(r.asked) == 1 && !strings.Contains(f.gateComment(testPR), "has asked Dependabot") {
			rec := httptest.NewRecorder()
			f.ServeHTTP(rec, req)
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, `{"message":"Server Error"}`)
			return
		}
		f.ServeHTTP(w, req)
	}))
	defer srv.Close()
	c := gh.New("token")
	c.BaseURL, c.MaxRetries = srv.URL+"/", 0
	f.compare = compared(1, named("go.sum")...)
	facts := goodFacts(t)
	facts.GatheredAt = t0.Add(time.Hour - time.Minute)
	moveTo(f, &facts, headB)
	cfg := Config{GitHub: c, Repo: testRepo, BotLogin: testBot, Rebaser: r, Now: func() time.Time { return t0.Add(time.Hour) }}
	if res, err := publish(t, cfg, files(t, facts, clean(t))); err == nil || res.Action != "" || len(r.asked) != 1 {
		t.Fatalf("%+v, %v, asked %q", res, err, r.asked)
	}
	// The comment is the one that was saved: for head B, with the ask.
	body := f.gateComment(testPR)
	m, ok := parseMarker(body)
	if !ok || m.Head != headB || !reflect.DeepEqual(m.AskedRebase, []string{headB}) || !strings.Contains(body, "has asked Dependabot") {
		t.Errorf("marker %+v (parsed %t); the saved comment was put back or lost the ask:\n%s", m, ok, body)
	}
}

// An ask that was made is remembered even when the comment that would
// say so cannot be written: the marker that is there gets the head, so
// the next run does not make the same ask again.
func TestRebaseAskSurvivesAFailedCommentWrite(t *testing.T) {
	for _, tc := range []struct {
		name     string
		failures int // of the app's comment writes in the second run
		asks     int // in all, after the third run
	}{
		{"the comment write fails, the marker write goes through", 1, 1},
		// Both fail: nothing remembers the ask, and it is made again.
		{"both writes fail", 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, r := newFake(t), &rebases{}
			// A first run without a token leaves the gate's comment.
			if _, err := heldRun(t, f, t0, headA, &recorder{}, nil, false); err != nil {
				t.Fatal(err)
			}
			f.compare = compared(1, named("go.sum")...)
			facts := goodFacts(t)
			facts.GatheredAt = t0.Add(9 * time.Minute)
			cfg := failingWrites(f, tc.failures, "/repos/o/r/issues/")
			cfg.Now, cfg.Rebaser = func() time.Time { return t0.Add(10 * time.Minute) }, r
			res, err := publish(t, cfg, files(t, facts, clean(t)))
			if err == nil || res.Action != "" || len(r.asked) != 1 {
				t.Fatalf("the run whose comment write fails: %+v, %v, asked %q", res, err, r.asked)
			}
			m, ok := parseMarker(f.gateComment(testPR))
			if want := map[int]int{1: 1, 2: 0}[tc.failures]; !ok || len(m.AskedRebase) != want {
				t.Errorf("marker asked_rebase %q (parsed %t), want %d head(s)", m.AskedRebase, ok, want)
			}
			// Still in the hold's first hour, where one ask is due: made
			// again only when nothing remembered it.
			if _, err := heldRun(t, f, t0.Add(20*time.Minute), headA, &recorder{}, r, false); err != nil {
				t.Fatal(err)
			}
			if len(r.asked) != tc.asks {
				t.Errorf("asked %d times in all, want %d", len(r.asked), tc.asks)
			}
		})
	}
}

// How many asks a hold may have had: one at once, one more for each hour
// it has lasted, three at most, and only the first for a hold that has
// not begun by the clock.
func TestRebaseAsksDue(t *testing.T) {
	for _, tc := range []struct {
		lasted time.Duration
		want   int
	}{
		{-time.Hour, 1},
		{0, 1},
		{time.Hour - time.Nanosecond, 1},
		{time.Hour, 2},
		{2*time.Hour - time.Nanosecond, 2},
		{2 * time.Hour, 3},
		{3 * time.Hour, 3},
		{1000 * time.Hour, 3},
		{time.Duration(1<<63 - 1), 3},
	} {
		if got := rebaseAsksDue(t0, t0.Add(tc.lasted)); got != tc.want {
			t.Errorf("a hold of %s: %d asks due, want %d", tc.lasted, got, tc.want)
		}
	}
	if got := rebaseAsksDue(time.Time{}, t0); got != 1 {
		t.Errorf("a hold with no beginning: %d asks due, want 1", got)
	}
	// As far apart as two times can be: the difference does not wrap.
	if got := rebaseAsksDue(time.Unix(-1<<40, 0), time.Unix(1<<40, 0)); got != 3 {
		t.Errorf("a hold longer than a Duration holds: %d asks due, want 3", got)
	}
	if got := rebaseAsks([]string{headA, headB, headA}, headA); got != 2 {
		t.Errorf("rebaseAsks = %d, want 2", got)
	}
	// The gate's comment (heldLead), the README and amendment 85 spell
	// these out in words.
	if maxRebaseAsks != 3 || rebaseAskEvery != time.Hour {
		t.Errorf("%d asks, %s apart: the comment, the README and the spec say three, an hour apart", maxRebaseAsks, rebaseAskEvery)
	}
	if maxRebaseAsks*3 > maxNotified {
		t.Errorf("the marker's list (%d) holds fewer than three heads' asks (%d each)", maxNotified, maxRebaseAsks)
	}
}

// One ask in a run, however many are due: a hold whose first ask came
// late (a token given later, an ask that failed) is asked for at each of
// the next runs, not three times in one.
func TestRebaseAsksOneInARun(t *testing.T) {
	f, r := newFake(t), &rebases{}
	// The hold begins with no token to ask with.
	if _, err := heldRun(t, f, t0, headA, &recorder{}, nil, false); err != nil {
		t.Fatal(err)
	}
	for i, step := range []struct {
		after time.Duration
		asks  int
	}{
		{6 * time.Hour, 1},
		{10 * time.Hour, 2},
		{14 * time.Hour, 3},
		{18 * time.Hour, 3},
	} {
		if _, err := heldRun(t, f, t0.Add(step.after), headA, &recorder{}, r, false); err != nil {
			t.Fatal(err)
		}
		if len(r.asked) != step.asks {
			t.Fatalf("run %d: asked %d times in all, want %d", i, len(r.asked), step.asks)
		}
		m, ok := parseMarker(f.gateComment(testPR))
		if !ok || rebaseAsks(m.AskedRebase, headA) != step.asks || len(m.AskedRebase) != step.asks || !m.HeldSince.Equal(t0) {
			t.Errorf("run %d: marker asked_rebase %q, held since %s (parsed %t)", i, m.AskedRebase, m.HeldSince, ok)
		}
	}
}

// The second ask is remembered like the first when the comment that would
// say so cannot be written: the marker that is there gets the head once
// more, and a run in the same hour of the hold does not make it again.
func TestSecondRebaseAskSurvivesAFailedCommentWrite(t *testing.T) {
	f, r := newFake(t), &rebases{}
	if _, err := heldRun(t, f, t0, headA, &recorder{}, r, false); err != nil || len(r.asked) != 1 {
		t.Fatalf("the first run: asked %q, %v", r.asked, err)
	}
	f.compare = compared(1, named("go.sum")...)
	facts := goodFacts(t)
	facts.GatheredAt = t0.Add(time.Hour - time.Minute)
	cfg := failingWrites(f, 1, "/repos/o/r/issues/")
	cfg.Now, cfg.Rebaser = func() time.Time { return t0.Add(time.Hour) }, r
	if res, err := publish(t, cfg, files(t, facts, clean(t))); err == nil || res.Action != "" || len(r.asked) != 2 {
		t.Fatalf("the run whose comment write fails: %+v, %v, asked %q", res, err, r.asked)
	}
	if m, ok := parseMarker(f.gateComment(testPR)); !ok || !reflect.DeepEqual(m.AskedRebase, []string{headA, headA}) {
		t.Errorf("marker asked_rebase %q (parsed %t), want the head twice", m.AskedRebase, ok)
	}
	if _, err := heldRun(t, f, t0.Add(90*time.Minute), headA, &recorder{}, r, false); err != nil || len(r.asked) != 2 {
		t.Errorf("a run in the same hour: asked %d times in all, %v, want 2", len(r.asked), err)
	}
}

// The owner's notification, a day into the hold, says how many times the
// gate asked for the head.
func TestHeldNoticeCountsTheAsks(t *testing.T) {
	f, r, rec := newFake(t), &rebases{}, &recorder{}
	if _, err := heldRun(t, f, t0, headA, rec, r, false); err != nil || len(rec.got) != 0 {
		t.Fatalf("the first run: %v, notifications %+v", err, rec.got)
	}
	now := t0.Add(25 * time.Hour)
	f.compare = compared(1, named("go.sum")...)
	facts := goodFacts(t)
	facts.GatheredAt = now.Add(-time.Minute)
	cfg := f.config(now, rec)
	cfg.Scheduled, cfg.Rebaser = true, r
	if res, err := publish(t, cfg, files(t, facts, clean(t))); err != nil || res.Action != ActionWait || !res.Held || len(r.asked) != 2 {
		t.Fatalf("a day later: %+v, %v, asked %q", res, err, r.asked)
	}
	if len(rec.got) != 1 || !strings.Contains(rec.got[0].Body, "The gate has asked Dependabot to rebase it, twice for this head.") {
		t.Errorf("notifications %+v", rec.got)
	}
	body := f.gateComment(testPR)
	if !strings.Contains(body, "The gate has asked Dependabot to rebase this pull request, twice for this head,") ||
		!strings.Contains(body, "up to 3 times for a head") || strings.Contains(body, "asks once for a head") {
		t.Errorf("the comment:\n%s", body)
	}
	if visible := body[strings.Index(body, "\n"):]; strings.Contains(visible, "@") {
		t.Errorf("the comment says \"@\":\n%s", body)
	}
}

// Amendment 85 adds no member to the marker: a head is in asked_rebase
// once for each ask, which the build before it (v0.3.0) reads as a head
// it asked for. That build reads no marker with a member it does not know
// and would lose every veto and first-seen time the comment kept, so the
// members a marker is written with are pinned here.
func TestMarkerOfRepeatedAsksIsTheOldMarkers(t *testing.T) {
	mk := marker{Outcome: ActionWait, Head: headA, HeldSince: t0, AskedRebase: []string{headB, headA, headA, headA}}
	got, ok := parseMarker(mk.String())
	if !ok || !reflect.DeepEqual(got.AskedRebase, mk.AskedRebase) {
		t.Fatalf("read back asked_rebase %q (parsed %t)", got.AskedRebase, ok)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(mk.String(), "<!-- dep-review:v2 "), " -->"))
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"asked_at", "asked_rebase", "asks", "cache", "deadline", "fingerprint", "first_seen", "head", "held_since",
		"not_before", "notified", "notified_failed", "notified_held", "notified_unread", "outcome", "vetoes_forgotten",
	}
	var names []string
	for name := range members {
		names = append(names, name)
	}
	slices.Sort(names)
	if !slices.Equal(names, want) {
		t.Errorf("the marker's members are\n%q, want v0.3.0's\n%q", names, want)
	}
}
