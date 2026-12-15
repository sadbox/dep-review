package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/sadbox/dep-review/internal/gh"
	"github.com/sadbox/dep-review/internal/land"
	"github.com/sadbox/dep-review/internal/veto"
)

// fetchTimeout leaves the job (20 minutes) time to upload what it wrote.
const fetchTimeout = 17 * time.Minute

// runFetch: dep-review fetch --classification <file> --repo-dir <dir> --out <dir> --app-slug <slug>
//
// Writes the facts file, the chunk files and the skip list
// (wire.AnsweredFile) into --out and appends review=<true|false> to
// $GITHUB_OUTPUT: whether a prepared read is left for the review job to
// put before the model. The skip list names every prepared read whose
// content key a gate's comment on an open Dependabot pull request of the
// repository remembers (land.RememberedKeys, spec section 11, amendment
// 91). It is a hint: publish reads the comments itself, and a read listed
// wrongly costs a question or waits. Any error exits non-zero with no
// facts file, and then nothing is decided.
func runFetch(args []string) error {
	fl := newFlagSet("fetch")
	classPath := fl.String("classification", "", "classification.json from classify (required)")
	repoDir := fl.String("repo-dir", "", "a clone with full history that holds the pull request's head; only its git objects are read (required)")
	out := fl.String("out", "", "directory to write the facts file, the chunks and the skip list into (required)")
	slug := fl.String("app-slug", "", slugUsage)
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *classPath == "" || *repoDir == "" || *out == "" || *slug == "" || fl.NArg() > 0 {
		return errors.New("fetch: --classification, --repo-dir, --out and --app-slug are required")
	}
	class, err := readClassification(*classPath)
	if err != nil {
		return err
	}
	// The job's own read-only token: the caller repository and public
	// upstreams.
	c, err := gh.NewFromEnv()
	if err != nil {
		return err
	}
	// The gate app's name, to know the gate's comments by: what they
	// remember is read here only for the skip list.
	cfg, err := landConfig(c, *slug)
	if err != nil {
		return err
	}
	if !strings.EqualFold(class.Repo, cfg.Repo) {
		return fmt.Errorf("fetch: the classification is about %.100q, and this job runs for %s", class.Repo, cfg.Repo)
	}
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	g, err := newGathering(cfg.GitHub)
	if err != nil {
		return err
	}
	defer g.close()
	facts, err := g.fetch(ctx, class, *repoDir, *out)
	if err != nil {
		return err
	}
	log.Printf("fetch: %s #%d: %s, %d updates", cfg.Repo, class.PR, facts.Facts.Ecosystem, len(facts.Facts.Updates))
	remembered, err := land.RememberedKeys(ctx, cfg)
	if err != nil {
		return err
	}
	ask, err := writeSkipList(*out, land.Reevaluation{Number: class.PR, Answered: remembered, Ask: true}, facts, veto.FromConfig(g.conf).Fingerprint())
	if err != nil {
		return err
	}
	return stepOutput("review", strconv.FormatBool(ask))
}
