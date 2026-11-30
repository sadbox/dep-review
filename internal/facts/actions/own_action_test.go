package actions

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sadbox/dep-review/internal/advisory"
	"github.com/sadbox/dep-review/internal/allow"
	"github.com/sadbox/dep-review/internal/facts"
)

// Spec section 11, amendment 82: an action of a repository on the
// policy's own list, pinned by tag with its actions.lock entry like any
// other action, is accepted like that repository's reusable workflows:
// on where its commit comes from, unread and with no age. Names, IDs and
// commits are own_test.go's, and so are GitHub's canned answers.

// ownActionBump is the pull request Dependabot opens for a release of an
// own action used from dir ("" for the repository itself, "/report" for
// a directory of it): the tag on the workflow line, and the list line,
// key, ref and commit of the repository's entry in actions.lock, whose
// key never has a directory.
func ownActionBump(dir, from, to, oldCommit, newCommit string, ownerID, repoID int64) []facts.File {
	files := lockedBump(ownRepo, from, to, oldCommit, newCommit, ownerID, repoID)
	workflow := func(tag string) string {
		return "jobs:\n  build:\n    steps:\n      - uses: " + ownRepo + dir + "@" + tag + "\n"
	}
	files[1] = file(ciPath, workflow(from), workflow(to))
	return files
}

func reportBumpOwn() []facts.File {
	return ownActionBump("/report", "v1.2.3", "v1.3.0", ownV123, ownV130, ownOwnerID, ownRepoID)
}

func TestOwnActionPin(t *testing.T) {
	const where = ciPath + ":4"
	want := pin{name: ownRepo, from: "v1.2.3", to: "v1.3.0", oldCommit: ownV123, newCommit: ownV130,
		ownerID: ownOwnerID, repoID: ownRepoID, where: where, subPaths: []string{"/report"}, own: true}
	pins, problem := readChangeSet(reportBumpOwn(), ownPolicy())
	if problem != "" || !reflect.DeepEqual(pins, []pin{want}) {
		t.Fatalf("pins %+v, problem %q; want %+v", pins, problem, want)
	}

	// What the files and the policy alone say.
	u := one(t, Changes(reportBumpOwn(), ownPolicy()))
	mustHold(t, "Own", u.Own)
	mustHold(t, "Increase", u.Increase)
	mustBeNo(t, "Major", u.Major, "both v1")
	if u.Name != ownRepo || u.Own.Source != "policy list own_workflows" || !strings.Contains(u.Own.Value, "uses one of its actions by a tag whose commit actions.lock records") {
		t.Errorf("update %s, Own %+v", u.Name, u.Own)
	}

	// Under a policy that does not name the repository the same pull
	// request is an ordinary action's: read, aged, and not own.
	for name, p := range map[string]allow.Policy{
		"no own list": testPolicy(),
		"another own repository": func() allow.Policy {
			p := ownPolicy()
			p.Own = p.Own[1:]
			return p
		}(),
		"on the owner-kept list only": func() allow.Policy {
			p := testPolicy()
			p.Listed[allow.GitHubActions] = append(p.Listed[allow.GitHubActions], "acme-infra/")
			return p
		}(),
	} {
		pins, problem := readChangeSet(reportBumpOwn(), p)
		if problem != "" || len(pins) != 1 || pins[0].own {
			t.Errorf("%s: pins %+v, problem %q; want one pin that is not own", name, pins, problem)
		}
		if u := one(t, Changes(reportBumpOwn(), p)); u.Own != (allow.Fact{}) {
			t.Errorf("%s: Own %+v, want it unset", name, u.Own)
		}
	}

	root := want
	root.subPaths, root.root = nil, true
	both := want
	both.where, both.called = ownCaller+":5", true
	for _, tc := range []struct {
		name  string
		files []facts.File
		want  []pin
	}{
		{"the repository itself as the action", ownActionBump("", "v1.2.3", "v1.3.0", ownV123, ownV130, ownOwnerID, ownRepoID), []pin{root}},
		// What a grouped pull request for one release is: the workflow
		// lines by commit and the action lines by tag, the same versions
		// and the same two commits. One update, accepted once.
		{"with the same release's workflow", append(lintBumpOwn(), reportBumpOwn()...), []pin{both}},
		// A caller whose workflow pin was on an older release: two updates
		// of one repository, both own.
		{"with a workflow that was on an older release", append(ownBump(ownLint, ownV122, "v1.2.2", ownV130, "v1.3.0"), reportBumpOwn()...), []pin{
			{name: ownRepo, from: "v1.2.2", to: "v1.3.0", oldCommit: ownV122, newCommit: ownV130, ownerID: ownOwnerID, repoID: ownRepoID, where: ownCaller + ":5", own: true, called: true},
			want,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pins, problem := readChangeSet(tc.files, ownPolicy())
			if problem != "" || !reflect.DeepEqual(pins, tc.want) {
				t.Errorf("problem %q, pins\n got %+v\nwant %+v", problem, pins, tc.want)
			}
		})
	}

	// A third party's action that moves in the same lockfile and the same
	// workflow is read and aged as it would be alone: only the own
	// repository's entry makes an own pin.
	grouped := ownAndThirdPartyBump()
	pins, problem = readChangeSet(grouped, ownPolicy())
	if problem != "" || len(pins) != 2 || pins[0].name != ownRepo || !pins[0].own || pins[1].name != "octo-org/tool" || pins[1].own {
		t.Errorf("grouped with a third party's action: pins %+v, problem %q", pins, problem)
	}
	res := Changes(grouped, ownPolicy())
	if !res.Shape.Holds() || len(res.Updates) != 2 || !res.Updates[0].Own.Holds() || res.Updates[1].Own != (allow.Fact{}) {
		t.Errorf("grouped with a third party's action: %+v", res)
	}
	// Without the list neither is own.
	if res := Changes(grouped, testPolicy()); !res.Shape.Holds() || len(res.Updates) != 2 || res.Updates[0].Own != (allow.Fact{}) || res.Updates[1].Own != (allow.Fact{}) {
		t.Errorf("grouped, no own list: %+v", res)
	}
}

// ownAndThirdPartyBump is one pull request that moves two actions used
// by one workflow, an own repository's and a third party's: two tag
// lines, and both entries of one actions.lock.
func ownAndThirdPartyBump() []facts.File {
	lock := func(ownTag, ownCommit, toolTag, toolCommit string) string {
		return fmt.Sprintf(`version: 'v0.0.3'
workflows:
    '.github/workflows/ci.yml':
        - '%[1]s@%[2]s'
        - 'octo-org/tool@%[4]s'
dependencies:
    '%[1]s@%[2]s':
        ref: '%[2]s'
        commit: 'sha1-%[3]s'
        owner_id: %[6]d
        repo_id: %[7]d
    'octo-org/tool@%[4]s':
        ref: '%[4]s'
        commit: 'sha1-%[5]s'
        owner_id: 501
        repo_id: 502
`, ownRepo, ownTag, ownCommit, toolTag, toolCommit, ownOwnerID, ownRepoID)
	}
	workflow := func(ownTag, toolTag string) string {
		return "jobs:\n  build:\n    steps:\n      - uses: " + ownRepo + "/report@" + ownTag + "\n      - uses: octo-org/tool@" + toolTag + "\n"
	}
	const toolOld, toolNew = "00000000000000000000000000000000000000a1", "00000000000000000000000000000000000000a2"
	return []facts.File{
		file(lockPath, lock("v1.2.3", ownV123, "v2.0.0", toolOld), lock("v1.3.0", ownV130, "v2.0.1", toolNew)),
		file(ciPath, workflow("v1.2.3", "v2.0.0"), workflow("v1.3.0", "v2.0.1")),
	}
}

func TestOwnActionPinRefuses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files []facts.File
		want  string
	}{
		// The lockfile at the base commit was written for another
		// repository under the name. That is not read as an ordinary
		// action instead.
		{"the lock records another repository", ownActionBump("/report", "v1.2.3", "v1.3.0", ownV123, ownV130, ownOwnerID, 9999),
			"actions.lock records other IDs for this repository than the policy's own list has"},
		{"the lock records another owner", ownActionBump("/report", "v1.2.3", "v1.3.0", ownV123, ownV130, 78, ownRepoID),
			"actions.lock records other IDs for this repository than the policy's own list has"},
		{"the lock records the other own repository's IDs", ownActionBump("", "v1.2.3", "v1.3.0", ownV123, ownV130, ownOwnerID, ownGateID),
			"actions.lock records other IDs for this repository than the policy's own list has"},
		// The action's commits are the lockfile's, the workflow's are its
		// line's: one release cannot be two commits.
		{"the workflow line and the lock entry name other commits", append(ownBump(ownLint, ownV123, "v1.2.3", ownOther, "v1.3.0"), reportBumpOwn()...),
			"pinned to other commits elsewhere"},
		// An own action is read as a tag pin only, like every action.
		{"a commit pin of the own action", commitBump(ownRepo+"/report", "v1.2.3", "v1.3.0", ownV123, ownV130),
			"the line pins a commit; only a tag pin that actions.lock records is read"},
		{"a tag pin with no lockfile", []facts.File{file(ciPath,
			"jobs:\n  build:\n    steps:\n      - uses: "+ownRepo+"/report@v1.2.3\n",
			"jobs:\n  build:\n    steps:\n      - uses: "+ownRepo+"/report@v1.3.0\n")},
			"no changed actions.lock entry gives the commits for it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pins, problem := readChangeSet(tc.files, ownPolicy())
			if problem == "" || len(pins) != 0 {
				t.Fatalf("the shape holds (pins %+v), want a problem with %q", pins, tc.want)
			}
			if !strings.Contains(problem, tc.want) {
				t.Errorf("problem %q, want it to contain %q", problem, tc.want)
			}
			if res := Changes(tc.files, ownPolicy()); res.Shape.Holds() || len(res.Updates) != 0 {
				t.Errorf("Changes: %+v", res)
			}
		})
	}

	// The line in another case is not an entry of the list (the match is
	// byte for byte), so alone it is an ordinary action: read, not own.
	other := lockedBump("Acme-Infra/CI", "v1.2.3", "v1.3.0", ownV123, ownV130, ownOwnerID, ownRepoID)
	if pins, problem := readChangeSet(other, ownPolicy()); problem != "" || len(pins) != 1 || pins[0].own {
		t.Errorf("the name in another case: pins %+v, problem %q; want one pin that is not own", pins, problem)
	}
}

func TestOwnActionGather(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	const repo = "repos/" + ownRepo

	t.Run("every fact holds: merged at once, unread and undated", func(t *testing.T) {
		adv := noAdvisories()
		res, net := gatherOwn(t, reportBumpOwn(), ownPolicy(), ownGitHub(ownV123, ownV130, "v1.3.0"), adv)
		u := one(t, res)
		for name, f := range map[string]allow.Fact{"Own": u.Own, "Bound": u.Bound, "NoRegress": u.NoRegress, "Clean": u.Clean} {
			mustHold(t, name, f)
		}
		if !strings.Contains(u.Bound.Value, "repository 4242 of owner 77, as the policy list own_workflows records") {
			t.Errorf("Bound value %q", u.Bound.Value)
		}
		if !strings.Contains(u.NoRegress.Value, "on branch main") {
			t.Errorf("NoRegress value %q", u.NoRegress.Value)
		}
		// No release is asked for: Clean is the advisories alone, asked
		// under the repository's name and the directory's.
		if strings.Contains(u.Clean.Value, "release") {
			t.Errorf("Clean value %q, want no word of a release", u.Clean.Value)
		}
		wantQueries := []advisory.Query{
			{Ecosystem: allow.GitHubActions, Name: ownRepo, From: "v1.2.3", To: "v1.3.0"},
			{Ecosystem: allow.GitHubActions, Name: ownRepo + "/report", From: "v1.2.3", To: "v1.3.0"},
		}
		if !slices.Equal(adv.asked, wantQueries) {
			t.Errorf("advisory queries %+v, want %+v", adv.asked, wantQueries)
		}
		if u.FirstSeen.Known() || u.FirstSeen.Unavailable || !strings.Contains(u.FirstSeen.Value, "no age is asked of an own action") {
			t.Errorf("FirstSeen = %+v", u.FirstSeen)
		}
		if net.requested("/releases/") || net.requested("compare/releases/") || len(net.seen) != 4 {
			t.Errorf("requests %v, want the four of ownGitHub and nothing about a release", net.seen)
		}

		d := decideOwn(t, res, ownPolicy(), now)
		if d.Outcome != allow.Merge || d.PerUpdate[0].RequiredAge != 0 {
			t.Errorf("decided %s %v, required age %v; want a merge with no age", d.Outcome, d.Reasons, d.PerUpdate[0].RequiredAge)
		}
		// Decided under a policy that does not name the repository it is
		// a person's, whatever the facts file says.
		if d := decideOwn(t, res, testPolicy(), now); d.Outcome != allow.Person || !slices.Equal(d.Reasons, []allow.Reason{allow.ReasonListMismatch}) {
			t.Errorf("decided under a policy without the list: %s %v", d.Outcome, d.Reasons)
		}
	})

	t.Run("one release as workflow and action: one update, merged", func(t *testing.T) {
		res, net := gatherOwn(t, append(lintBumpOwn(), reportBumpOwn()...), ownPolicy(), ownGitHub(ownV123, ownV130, "v1.3.0"), noAdvisories())
		u := one(t, res)
		mustHold(t, "Own", u.Own)
		if !strings.Contains(u.Own.Value, "pin its workflow files by commit and use its actions by a tag") || !strings.Contains(u.FirstSeen.Value, "own workflow or action") {
			t.Errorf("Own %q, FirstSeen %q", u.Own.Value, u.FirstSeen.Value)
		}
		if len(net.seen) != 4 {
			t.Errorf("%d requests, want four: %v", len(net.seen), net.seen)
		}
		if d := decideOwn(t, res, ownPolicy(), now); d.Outcome != allow.Merge {
			t.Errorf("decided %s %v, want a merge", d.Outcome, d.Reasons)
		}
	})

	t.Run("without the list the same pull request is read and aged", func(t *testing.T) {
		github := ownGitHub(ownV123, ownV130, "v1.3.0")
		github[repo+"/compare/releases/v1..."+ownV130] = canned{404, `{"message":"Not Found","status":"404"}`}
		github[repo+"/releases/tags/v1.3.0"] = canned{404, `{"message":"Not Found","status":"404"}`}
		res, net := gatherOwn(t, reportBumpOwn(), testPolicy(), github, noAdvisories())
		u := one(t, res)
		if u.Own != (allow.Fact{}) {
			t.Errorf("Own %+v, want it unset", u.Own)
		}
		// The release is asked for, and there is none: what sent the
		// owner's own actions to a person before this amendment.
		mustBeNo(t, "Clean", u.Clean, "tag v1.3.0 has no release")
		if !net.requested("/releases/tags/v1.3.0") {
			t.Errorf("the release was not asked for: %v", net.seen)
		}
	})

	for _, tc := range []struct {
		name    string
		files   []facts.File
		github  map[string]canned
		outcome allow.Outcome
		reasons []allow.Reason
	}{
		// The right name with a wrong ID at GitHub: the name was registered
		// again. The lock and the list still agree, so Shape holds and
		// Bound is what says no.
		{"another repository under the name", reportBumpOwn(), func() map[string]canned {
			g := ownGitHub(ownV123, ownV130, "v1.3.0")
			g[repo] = canned{200, fmt.Sprintf(`{"id":9999,"full_name":%q,"default_branch":"main","owner":{"id":%d}}`, ownRepo, ownOwnerID)}
			return g
		}(), allow.Person, []allow.Reason{allow.ReasonNotBound}},
		// On a release branch only: enough for another publisher's action,
		// not for an own one.
		{"the new commit is not on the default branch", reportBumpOwn(), func() map[string]canned {
			g := ownGitHub(ownV123, ownV130, "v1.3.0")
			g[repo+"/compare/main..."+ownV130] = canned{200, `{"status":"diverged","ahead_by":1,"behind_by":6}`}
			return g
		}(), allow.Person, []allow.Reason{allow.ReasonRegress}},
		{"a major", ownActionBump("/report", "v1.3.0", "v2.0.0", ownV130, ownV200, ownOwnerID, ownRepoID),
			ownGitHub(ownV130, ownV200, "v2.0.0"), allow.Person, []allow.Reason{allow.ReasonMajorOwn}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, net := gatherOwn(t, tc.files, ownPolicy(), tc.github, noAdvisories())
			mustHold(t, "Own", one(t, res).Own)
			if net.requested("/releases/") || net.requested("compare/releases/") {
				t.Errorf("a release or a release branch was asked for: %v", net.seen)
			}
			if d := decideOwn(t, res, ownPolicy(), now); d.Outcome != tc.outcome || !slices.Equal(d.Reasons, tc.reasons) {
				t.Errorf("decided %s %v, want %s %v", d.Outcome, d.Reasons, tc.outcome, tc.reasons)
			}
		})
	}
}
