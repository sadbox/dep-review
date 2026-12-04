package land

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/sadbox/dep-review/internal/gh"
)

// rebaseCommand is the whole comment that has Dependabot rebuild a pull
// request on the default branch as it is now. It is a constant: nothing
// of a pull request, a dependency or a registry is ever put into it.
//
// The command is Dependabot's `recreate` and not its `rebase` (spec
// section 11, amendment 89): Dependabot left `rebase` unanswered too
// often. What is asked for is the same, a new head of the same pull
// request, and the names here keep the word for it.
//
// A comment by the gate's app must never hold it. Dependabot would not
// take it from an app (it answers "only users with push access can use
// that command", to an app that merges in the repository too), and a
// comment that held it would read as a command to anyone looking.
const rebaseCommand = "@dependabot recreate"

// Rebaser asks Dependabot to rebuild a pull request whose merge the gate
// holds because the default branch changed one of its files (spec section
// 11, amendments 84 and 85). Dependabot takes its commands from a user who can
// push to the repository and from nobody else, so an implementation is
// not the gate app's client.
type Rebaser interface {
	// AskRebase posts rebaseCommand on pull request number of repo, and
	// nothing else. An error means it was not posted.
	AskRebase(ctx context.Context, repo string, number int) error
}

// UserRebaser is the Rebaser of a repository whose owner gave the gate a
// token of their own for this one thing. The token is a user's, and the
// one request made with it is the comment: it is not the client the gate
// reads, comments, sets statuses or merges with, and nothing else is ever
// asked of GitHub with it.
type UserRebaser struct {
	// GitHub is a client with the user's token.
	GitHub *gh.Client
}

// NewUserRebaser returns the Rebaser for a user's token.
func NewUserRebaser(token string) *UserRebaser {
	return &UserRebaser{GitHub: gh.New(token)}
}

// AskRebase implements Rebaser.
func (r *UserRebaser) AskRebase(ctx context.Context, repo string, number int) error {
	if r == nil || r.GitHub == nil {
		return errors.New("land: no client to ask Dependabot with")
	}
	if !gh.ValidRepo(repo) || number < 1 {
		return fmt.Errorf("land: %.100q#%d is not a pull request", repo, number)
	}
	return r.GitHub.Post(ctx, fmt.Sprintf("repos/%s/issues/%d/comments", repo, number), map[string]string{"body": rebaseCommand}, nil)
}

// maxRebaseAsks is how many times Dependabot is asked to rebase for one
// head, and rebaseAskEvery how much longer a hold must have lasted for
// each ask after the first (spec section 11, amendment 85).
//
// Dependabot does not take every command. On 2026-12-01 three of nine
// were lost: no reaction on the comment, which is how it acknowledges
// one, and no new head, until a second, identical comment was rebuilt
// within a minute. So one ask for a head is not enough, and asking
// without end would be noise on a pull request Dependabot will not
// rebuild at all (one older than 30 days, one somebody else pushed to).
const (
	maxRebaseAsks  = 3
	rebaseAskEvery = time.Hour
)

// rebaseAsksDue is how many asks a head may have had by now whose hold
// began at since: one from the first run that holds it, one more for
// every rebaseAskEvery the hold has lasted, and never more than
// maxRebaseAsks. A hold that has not begun by now's clock gets the first
// and no other.
func rebaseAsksDue(since, now time.Time) int {
	if since.IsZero() || !now.After(since) {
		return 1
	}
	if lasted := now.Sub(since) / rebaseAskEvery; lasted < maxRebaseAsks {
		return 1 + int(lasted)
	}
	return maxRebaseAsks
}

// rebaseAsks is how many times asked, the list the gate's comment keeps,
// has head: once for each ask made for it.
func rebaseAsks(asked []string, head string) int {
	n := 0
	for _, h := range asked {
		if h == head {
			n++
		}
	}
	return n
}

// askRebase asks Dependabot to rebase pull request number when an ask is
// due: asked has head fewer times than a hold that began at since may
// have had asks by now (rebaseAsksDue). It adds head once the comment is
// posted, and makes one ask at most. Dependabot answers a command it took
// with a new head, which gets a run of its own; one it lost leaves the
// head held, and the next run an hour or more into the hold asks again.
// made says the command was posted in this call.
//
// The command names a pull request, not a commit, so the pull request is
// read again first: when it is no longer open at head on branch (it was
// rebuilt, closed or retargeted since the evaluation read it) nobody is
// asked and nothing is remembered, because the head that is there now has
// a run of its own, or will.
//
// An ask that failed is an error and is not remembered: the next run that
// holds the head asks again. With no Rebaser nobody is asked and nothing
// is remembered, so a repository that is given a token later asks then.
func askRebase(ctx context.Context, cfg Config, asked *[]string, since, now time.Time, number int, head, branch string) (made bool, err error) {
	if cfg.Rebaser == nil || rebaseAsks(*asked, head) >= rebaseAsksDue(since, now) {
		return false, nil
	}
	cur, err := getPull(ctx, cfg, number)
	if err != nil {
		return false, fmt.Errorf("land: ask Dependabot to rebase: the pull request could not be read again: %w", err)
	}
	if cur.changed(head) != "" {
		return false, nil
	}
	// The same look merge takes: the base is still the repository's
	// default branch, and that is still the branch the evaluation was for.
	// An answer that does not say which branch that is has confirmed
	// nothing: it is an error like a read that failed, not a quiet skip.
	def, err := cur.defaultBranch(cfg.Repo)
	if err != nil {
		return false, fmt.Errorf("land: ask Dependabot to rebase: the pull request could not be read again: %w", err)
	}
	if def != branch || cur.Base.Ref != branch {
		return false, nil
	}
	if err := cfg.Rebaser.AskRebase(ctx, cfg.Repo, number); err != nil {
		return false, fmt.Errorf("land: ask Dependabot to rebase: %w", err)
	}
	*asked = remembered(*asked, head)
	return true, nil
}

// remembered is list with head added, cut to the last maxNotified.
func remembered(list []string, head string) []string {
	if list = append(slices.Clone(list), head); len(list) > maxNotified {
		list = list[len(list)-maxNotified:]
	}
	return list
}
