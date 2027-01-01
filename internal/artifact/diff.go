package artifact

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"golang.org/x/mod/semver"
)

const (
	// bundleBytes is the size above which one file of an npm or Actions
	// artifact is shown as its new lines only (spec section 7). Such a
	// file is build output: a line-by-line diff of two builds is mostly
	// lines that moved.
	bundleBytes = 256 << 10
	// contextLines is how many unchanged lines are shown around a change.
	contextLines = 3
	// maxFileBytes is reader.maxFile: no file the gate has met comes near
	// it. reader.maxText is maxBudgetBytes, the largest budget Prepare
	// accepts, so a read that could still be full is never cut short.
	maxFileBytes = 64 << 20
)

// section is one changed or added text file, ready to be shown.
type section struct {
	// path is the file's path in the artifact, as it is (not escaped).
	path string
	// file is the new file's size and hash, for the unread list should
	// the budget leave the section out.
	file file
	// header is the gate's line that introduces the file, without its
	// newline.
	header string
	// hunks is the text, escaped: whole lines, each hunk starting with
	// an "@@" line. A file that is now empty has none.
	hunks []string
	// bundle: the file is shown in the bundle view. It only matters to
	// the targeted read, which sends such a file's marked hunks only.
	bundle bool
}

// isText is the gate's whole definition of text: valid UTF-8 with no NUL
// byte. There is no "mostly text": a file that is not text is listed as
// unread.
func isText(b []byte) bool {
	return utf8.Valid(b) && bytes.IndexByte(b, 0) < 0
}

// compare lists the paths whose bytes differ between two trees or exist
// only in the new one, and the paths that exist only in the old one, both
// sorted. What changed is decided here, from the extracted bytes; git only
// formats one file's change at a time, so nothing git decides not to
// print can drop a file from the list.
func compare(oldTree, newTree *tree) (changed, removed []string) {
	for p, nf := range newTree.files {
		if of, ok := oldTree.files[p]; !ok || of != nf {
			changed = append(changed, p)
		}
	}
	for p := range oldTree.files {
		if _, ok := newTree.files[p]; !ok {
			removed = append(removed, p)
		}
	}
	sort.Strings(changed)
	sort.Strings(removed)
	return changed, removed
}

// readChanged turns every changed or added file into a section, or into
// an unread entry when it is not text or is past maxFile or maxText.
func readChanged(ctx context.Context, kind Kind, oldTree, newTree *tree, changed []string, d *differ, maxFile int64, maxText int) ([]section, []unreadFile, error) {
	var sections []section
	var unread []unreadFile
	held := 0                 // bytes of text in sections
	var siblings siblingIndex // made at the first added file
	for _, p := range changed {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		nf := newTree.files[p]
		if nf.size > maxFile || held > maxText {
			unread = append(unread, unreadFile{p, nf})
			continue
		}
		content, err := newTree.root.ReadFile(p)
		if err != nil {
			return nil, nil, err
		}
		if !isText(content) {
			unread = append(unread, unreadFile{p, nf})
			continue
		}

		status := "added"
		var before []byte
		var sibling string // the old file an added file is compared with, if any
		if _, ok := oldTree.files[p]; !ok {
			if siblings == nil {
				siblings = newSiblingIndex(oldTree)
			}
			if sp, ok := siblings.sibling(p); ok && oldTree.files[sp].size <= maxFile {
				b, err := oldTree.root.ReadFile(sp)
				if err != nil {
					return nil, nil, err
				}
				if isText(b) {
					sibling, before = sp, b
				}
			}
		}
		if of, ok := oldTree.files[p]; ok {
			// When there is nothing readable to compare with, the
			// model is shown all of the new file.
			status = "changed"
			if of.size > maxFile {
				status = "changed; the old version is too large to compare with, so the whole file is shown as added"
			} else if before, err = oldTree.root.ReadFile(p); err != nil {
				return nil, nil, err
			} else if !isText(before) {
				before = nil
				status = "changed; the old version is not text, so the whole file is shown as added"
			}
		}

		s := section{path: p, file: nf}
		bundle := (kind == NPMTarball || kind == ActionTarball) && len(content) > bundleBytes
		hunks, more, err := render(ctx, d, bundle, before, content)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", escapeLine(p), err)
		}
		hunks = escapeAll(hunks)
		if sibling != "" {
			// The comparison counts only when it shows less than the
			// whole file would, as the chunks count it (escaped, with
			// the header): a sibling that is not like the new file adds
			// its own lines as removed ones.
			whole, wholeMore, err := render(ctx, d, bundle, nil, content)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", escapeLine(p), err)
			}
			whole = escapeAll(whole)
			from := status + "; shown as its changes from " + escapeLine(sibling) +
				", a file of the same name in the old version under a directory named for another version" + more
			if shown(from, hunks) < shown(status+wholeMore, whole) {
				status = from
			} else {
				hunks, status = whole, status+wholeMore
			}
		} else {
			status += more
		}
		s.bundle = bundle
		for _, h := range hunks {
			held += len(h)
			s.hunks = append(s.hunks, h)
		}
		s.header = "== file: " + escapeLine(p) + " (" + status + ")"
		sections = append(sections, s)
	}
	return sections, unread, nil
}

// render is a file's hunks against before (nil for none), in the bundle
// view or as a diff, and what the header says of the view.
func render(ctx context.Context, d *differ, bundle bool, before, content []byte) ([]string, string, error) {
	switch {
	case before != nil && bytes.Equal(before, content):
		// Only an added file compared with its sibling can be the
		// same as what it is compared with; git prints nothing then.
		return nil, "; there are none: it is the same text", nil
	case bundle:
		hunks := newLines(before, content)
		more := fmt.Sprintf("; larger than %d KB, so only the lines that occur nowhere in the old version are shown, with %d lines around each",
			bundleBytes>>10, contextLines)
		if len(hunks) == 0 {
			more += "; there are none: lines were only removed or moved"
		}
		return hunks, more, nil
	case len(content) == 0 && len(before) == 0:
		return nil, "; empty", nil
	default:
		hunks, err := d.diff(ctx, before, content)
		return hunks, "", err
	}
}

// shown is how many bytes a section takes in a chunk: its header line
// and its hunks, which are escaped already. A file split over chunks
// repeats its header in each; that is not counted, and can tip the
// choice only by the header's length a chunk.
func shown(status string, hunks []string) int {
	n := len(status) + 1
	for _, h := range hunks {
		n += len(h)
	}
	return n
}

func escapeAll(hunks []string) []string {
	for i, h := range hunks {
		hunks[i] = escapeText(h)
	}
	return hunks
}

// siblingIndex finds, for a file only the new version has, the file of
// the old version it is compared with (spec section 11, amendment 94): the
// same path with its nearest directory named for a version (v1.45.0, or
// 1.45.0) replaced by another such name, the highest of those the old
// version has. A release that adds a directory for a new version of
// something it carries, as go.opentelemetry.io/otel adds one for each
// semantic-conventions version, adds files that are mostly the previous
// version's; shown whole, they were most of the read. Only the old
// version is looked in: what the model does not see again is what the
// version the repository already has already had.
type siblingIndex map[string][]siblingFile

type siblingFile struct{ version, path string }

func newSiblingIndex(old *tree) siblingIndex {
	x := siblingIndex{}
	for p := range old.files {
		parts := strings.Split(p, "/")
		// Only the nearest version directory: sibling looks up no other.
		for i := len(parts) - 2; i >= 0; i-- {
			if v, ok := versionName(parts[i]); ok {
				k := blankPart(parts, i)
				x[k] = append(x[k], siblingFile{v, p})
				break
			}
		}
	}
	return x
}

// sibling is the old file an added file at p is compared with.
func (x siblingIndex) sibling(p string) (string, bool) {
	parts := strings.Split(p, "/")
	for i := len(parts) - 2; i >= 0; i-- {
		v, ok := versionName(parts[i])
		if !ok {
			continue
		}
		// Only the nearest version-named directory counts.
		var best siblingFile
		for _, c := range x[blankPart(parts, i)] {
			if semver.Compare(c.version, v) == 0 {
				continue
			}
			switch cmp := semver.Compare(c.version, best.version); {
			case best.path == "", cmp > 0,
				cmp == 0 && len(c.path) > len(best.path),
				cmp == 0 && len(c.path) == len(best.path) && c.path > best.path:
				best = c
			}
		}
		return best.path, best.path != ""
	}
	return "", false
}

// versionName is a directory name read as a semantic version, with the
// "v" it may lack: major, minor and patch, as semver.org has it, and not
// x/mod's shorthands, which would make any number (a year, say) one.
func versionName(s string) (string, bool) {
	if !strings.HasPrefix(s, "v") {
		s = "v" + s
	}
	core, _, _ := strings.Cut(s, "+")
	core, _, _ = strings.Cut(core, "-")
	return s, semver.IsValid(s) && strings.Count(core, ".") == 2
}

func blankPart(parts []string, i int) string {
	c := slices.Clone(parts)
	c[i] = "\x00"
	return strings.Join(c, "/")
}

// unreadFile is a changed or added file the model is not shown.
type unreadFile struct {
	path string
	file file
}

// newLines is the bundle view: the lines of content that occur nowhere in
// before, each with contextLines lines around it. The hunks look like a
// unified diff's with nothing removed: "+" for a new line, a space for
// context.
func newLines(before, content []byte) []string {
	have := map[string]bool{}
	for _, l := range splitLines(before) {
		have[l] = true
	}
	lines := splitLines(content)
	var hunks []string
	for i := 0; i < len(lines); i++ {
		if have[lines[i]] {
			continue
		}
		// A hunk runs from contextLines before this new line to
		// contextLines after the last new line whose context touches.
		start := max(0, i-contextLines)
		last := i
		for j := i + 1; j < len(lines) && j <= last+2*contextLines+1; j++ {
			if !have[lines[j]] {
				last = j
			}
		}
		end := min(len(lines), last+contextLines+1)
		var b strings.Builder
		fmt.Fprintf(&b, "@@ +%d,%d @@\n", start+1, end-start)
		for j := start; j < end; j++ {
			if have[lines[j]] {
				b.WriteByte(' ')
			} else {
				b.WriteByte('+')
			}
			b.WriteString(lines[j])
			b.WriteByte('\n')
		}
		hunks = append(hunks, b.String())
		i = end - 1
	}
	return hunks
}

// splitLines splits at "\n" only, which is what git does too. A last line
// without a newline is a line.
func splitLines(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

// differ runs git diff for one Prepare.
type differ struct {
	git string
	// cwd is an empty directory, pair holds the two files being
	// compared, under fixed names.
	cwd, pair string
	env       []string
}

// newDiffer sets up the directories git runs in, under work, which must
// be an absolute path with its symbolic links resolved.
//
// What makes the diff safe is where and how git runs, not only "--text":
// the two files are copies under fixed names in a directory of their own,
// so no .gitattributes of the artifact can mark one binary, re-encode it
// or filter it; the working directory is empty and
// GIT_CEILING_DIRECTORIES stops the search for a repository right above
// it, whose configuration and attributes would apply to "diff
// --no-index"; and the environment is written out in full.
func newDiffer(git, work string) (*differ, error) {
	d := &differ{git: git, cwd: filepath.Join(work, "cwd"), pair: filepath.Join(work, "pair")}
	home := filepath.Join(work, "home")
	for _, dir := range []string{d.cwd, d.pair, home} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return nil, err
		}
	}
	d.env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		// Nothing is there: no git/config, no git/attributes.
		"XDG_CONFIG_HOME=" + filepath.Join(home, "xdg"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_CEILING_DIRECTORIES=" + work,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"LC_ALL=C",
	}
	return d, nil
}

// diff returns the hunks of "git diff --no-index --text" between two
// texts that differ, not yet escaped and without git's own header lines.
func (d *differ) diff(ctx context.Context, before, after []byte) ([]string, error) {
	a, b := filepath.Join(d.pair, "old"), filepath.Join(d.pair, "new")
	if err := os.WriteFile(a, before, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(b, after, 0o600); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, d.git, "diff", "--no-index", "--text",
		"--no-color", "--no-ext-diff", "--no-textconv", "--no-renames",
		// Spelled out so the text, and with it the content key, does
		// not depend on a default.
		"--diff-algorithm=myers", fmt.Sprintf("--unified=%d", contextLines), "--inter-hunk-context=0",
		"--", a, b)
	cmd.Dir = d.cwd
	cmd.Env = d.env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	// git diff exits 1 when the files differ, which they do.
	var exit *exec.ExitError
	switch {
	case err == nil:
		return nil, errors.New("git diff reports no difference between two files that differ")
	case !errors.As(err, &exit) || exit.ExitCode() != 1:
		// The cause stays text: Prepare's caller classes errors with
		// errors.Is (api.go), and an exec or context error under this one
		// must not put it in a class.
		return nil, fmt.Errorf("git diff: %v: %s", err, clip(stderr.String())) //nolint:errorlint // see above
	}

	// Everything before the first hunk is git's header.
	out := stdout.String()
	if !strings.HasPrefix(out, "@@ ") {
		i := strings.Index(out, "\n@@ ")
		if i < 0 {
			return nil, errors.New("git diff printed no hunk for two files that differ")
		}
		out = out[i+1:]
	}
	return splitHunks(out), nil
}

// splitHunks cuts a diff body before every hunk header. Only a hunk
// header starts with "@@": every line of content starts with a space, "+",
// "-" or "\".
func splitHunks(body string) []string {
	if !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	var hunks []string
	start := 0
	for i := 0; i < len(body); {
		if i > start && strings.HasPrefix(body[i:], "@@ ") {
			hunks = append(hunks, body[start:i])
			start = i
		}
		i += strings.IndexByte(body[i:], '\n') + 1
	}
	return append(hunks, body[start:])
}
