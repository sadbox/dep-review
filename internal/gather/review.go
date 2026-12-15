package gather

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/sadbox/dep-review/internal/allow"
	"github.com/sadbox/dep-review/internal/artifact"
	"github.com/sadbox/dep-review/internal/veto"
	"github.com/sadbox/dep-review/internal/wire"
)

// Review is the review job for one pull request. It needs nothing of
// GitHub: it reads a directory and writes a file.
type Review struct {
	// Reviewer asks the model, for every prepared read not on the skip
	// list: this job takes no verdict of an earlier run, and only publish
	// reads what the gate's comments remember (spec section 11,
	// amendments 39 and 91).
	Reviewer veto.Reviewer
	// Fingerprint is the reviewer's (veto.Config.Fingerprint). Every
	// verdict Run writes carries it.
	Fingerprint string
	// Answered, when not nil, is the skip list: a prepared read whose
	// content key is in it is not put before the reviewer and gets no
	// entry, and when the reviewer was not called at all no verdicts file
	// is written, so that a file means the model was asked. It is a list
	// of what to skip and never a source of verdicts: publish finds the
	// answers to the skipped reads in the gate's comments, or the reads
	// wait. Both review jobs pass one, refresh's or fetch's (spec section
	// 11, amendments 64 and 91); nil asks about every read.
	Answered map[string]bool
	// Asked, when not nil, is shared by the reviews one job runs, one pull
	// request after another (the scheduled run's): a content key one of
	// them put before the reviewer is not put before it again in that
	// job. What the reviewer gave for it, an answer or the failure to get
	// one, is recorded for every later read with the key, as it was
	// recorded the first time. The key covers the chunks and the update,
	// and every verdict of one job is under its reviewer's fingerprint, so
	// a recorded verdict is the answer to the same question. A key on the
	// skip list is still skipped. Not for concurrent use (spec section 11,
	// amendment 90).
	Asked Asked
	// Logf, when set, receives one line for each read: reviewed, or why
	// not. Error text is quoted.
	Logf func(format string, args ...any)
}

// Asked is what one job has put before the reviewer, by content key.
type Asked map[string]wire.Verdict

// Run reads the facts directory the fetch job wrote, gets a verdict for
// every prepared read, once for each content key, and writes the verdicts
// file into out, which it creates. With a skip list (Answered) it asks
// only about the reads that are not on it, and writes no file when it
// has a verdict for none. A verdict taken from Asked counts as asked.
//
// The directory is believed only as far as internal/wire verified it;
// anything else is an error, before the reviewer sees a byte and with no
// verdicts file written. A chunk is bytes here: hashed and handed on,
// never parsed.
//
// A reviewer's error is recorded, not returned: veto.ErrUnusable as Read
// refused (person), any other as Read none (the pull request waits and
// the next run asks again). A verdict the verdicts file cannot carry is
// recorded as Read refused, never dropped: an objection must not turn
// into a wait. After the context ended a read gets no entry, which
// wire.Join reads as not reviewed.
//
// When the context ends the verdicts gathered so far are still written,
// and Run returns them with the context's error: the file is good, the
// review is incomplete. Every other error means no file.
func (r Review) Run(ctx context.Context, dir, out string) (wire.Verdicts, error) {
	if r.Reviewer == nil {
		return wire.Verdicts{}, errors.New("gather: no reviewer")
	}
	// A fingerprint wire refuses would make every verdict unwritable.
	if !recordable(wire.Verdict{Key: r.Fingerprint, Fingerprint: r.Fingerprint, Read: allow.ReadNone}) {
		return wire.Verdicts{}, errors.New("gather: the reviewer's fingerprint is not a lower-case hex SHA-256")
	}
	// The fetch job's own file; wire.DecodeFacts refuses one over its size.
	b, err := os.ReadFile(filepath.Join(dir, wire.FactsFile))
	if err != nil {
		return wire.Verdicts{}, fmt.Errorf("gather: facts file: %w", err)
	}
	f, err := wire.DecodeFacts(b)
	if err != nil {
		return wire.Verdicts{}, err
	}
	chunks := filepath.Join(dir, wire.ChunksDir)
	if err := wire.VerifyChunks(chunks, f); err != nil {
		return wire.Verdicts{}, err
	}

	verdicts := wire.Verdicts{Version: wire.Version, Verdicts: []wire.Verdict{}}
	done := map[string]bool{}
	asked := false
	for i, u := range f.Facts.Updates {
		// Two updates with the same read have one verdict: the file holds
		// one entry for each key.
		if u.Prepared.Status != wire.Prepared || done[u.Prepared.Key] || r.Answered[u.Prepared.Key] {
			continue
		}
		if earlier, ok := r.Asked[u.Prepared.Key]; ok {
			r.logf("gather: update %d (%q): put before the reviewer earlier in this job: %q", i, u.Name, earlier.Read)
			asked = true
			done[earlier.Key] = true
			verdicts.Verdicts = append(verdicts.Verdicts, earlier)
			continue
		}
		if ctx.Err() != nil {
			r.logf("gather: update %d (%q): not reviewed", i, u.Name)
			continue
		}
		// The key is the facts file's and the fingerprint this reviewer's,
		// whatever the reviewer's answer carries.
		v := wire.Verdict{Key: u.Prepared.Key, Fingerprint: r.Fingerprint}
		asked = true
		if v.Read, v.Veto, err = r.review(ctx, chunks, f, i); err != nil {
			return wire.Verdicts{}, err
		}
		done[v.Key] = true
		if r.Asked != nil {
			r.Asked[v.Key] = v
		}
		verdicts.Verdicts = append(verdicts.Verdicts, v)
	}
	if r.Answered != nil && !asked {
		// The scheduled run: nobody was asked, in this pull request's
		// review or earlier in the job, and a file would say that
		// somebody was.
		return verdicts, ctx.Err()
	}

	b, err = wire.EncodeVerdicts(verdicts)
	if err != nil {
		return wire.Verdicts{}, err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return wire.Verdicts{}, err
	}
	if err := os.WriteFile(filepath.Join(out, wire.VerdictsFile), b, 0o644); err != nil {
		return wire.Verdicts{}, err
	}
	return verdicts, ctx.Err()
}

// review puts the prepared read of update number i before the reviewer
// and returns what to record for it. The error is a chunk file that is
// no longer what wire.VerifyChunks saw.
func (r Review) review(ctx context.Context, chunks string, f wire.Facts, i int) (allow.ReadState, *allow.Veto, error) {
	u := f.Facts.Updates[i]
	// The read as internal/artifact prepared it, as far as the facts file
	// carries it: the two artifact references are not in the file, and
	// the reviewer does not use them.
	read := artifact.Prepared{
		Pair:   artifact.Pair{Ecosystem: f.Facts.Ecosystem, Name: u.Name, From: u.From, To: u.To},
		Unread: u.Prepared.Unread,
		State:  u.Prepared.State,
		Key:    u.Prepared.Key,
	}
	for j, c := range u.Prepared.Chunks {
		// Read again, so that what is sent is what the facts file lists
		// and not what was in the directory a moment ago.
		text, err := wire.ReadChunk(chunks, c)
		if err != nil {
			return "", nil, fmt.Errorf("gather: chunk %s: %w", c.Name, err)
		}
		read.Chunks = append(read.Chunks, artifact.Chunk{Index: j, Text: string(text)})
	}

	answer, err := r.Reviewer.Review(ctx, veto.Request{Read: read})
	switch {
	case errors.Is(err, veto.ErrUnusable):
		r.logf("gather: update %d (%q): the reviewer will not take the read: %q", i, u.Name, err.Error())
		return allow.ReadRefused, nil, nil
	case err != nil:
		r.logf("gather: update %d (%q): no verdict: %q", i, u.Name, err.Error())
		return allow.ReadNone, nil, nil
	}
	// Anything but a plain no_veto is an objection.
	var objection *allow.Veto
	if answer.Answer != veto.NoVeto {
		objection = &allow.Veto{Category: string(answer.Category), Quotes: answer.Quotes, Notes: answer.Notes}
	}
	if !recordable(wire.Verdict{Key: u.Prepared.Key, Fingerprint: r.Fingerprint, Read: answer.Read, Veto: objection}) {
		r.logf("gather: update %d (%q): the reviewer's verdict is not one the verdicts file carries", i, u.Name)
		return allow.ReadRefused, nil, nil
	}
	r.logf("gather: update %d (%q): reviewed: %q", i, u.Name, answer.Answer)
	return answer.Read, objection, nil
}

// recordable reports whether the verdicts file carries v: internal/wire
// checks a verdict when it is written, and one that fails there must not
// take the whole file with it.
func recordable(v wire.Verdict) bool {
	_, err := wire.EncodeVerdicts(wire.Verdicts{Version: wire.Version, Verdicts: []wire.Verdict{v}})
	return err == nil
}

func (r Review) logf(format string, args ...any) {
	if r.Logf != nil {
		r.Logf(format, args...)
	}
}
