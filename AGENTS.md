# AGENTS.md

For agents and contributors who change or review code in this repository. The [README](README.md)
describes what the gate does and [docs/v0.2-spec.md](docs/v0.2-spec.md) specifies it. This file is
what to know before touching either, and it links to them instead of repeating them.

## What this is

dep-review is a merge gate for Dependabot pull requests, shipped as a reusable GitHub Actions
workflow (`.github/workflows/gate.yml`) and the Go program its jobs build and run
(`cmd/dep-review`, one subcommand per job). Deterministic code grants a merge from facts it takes
from the manifests at two commits, the registries and GitHub; a model reads the changed code and can
only veto; everything the gate does not recognise goes to a person. Other repositories call the
workflow at a pinned commit, so a change here changes what merges into them with no person looking.

## Build, test, run

There is no Makefile, Dockerfile or build script. The Go toolchain is the build, at the version on
the `go` line of `go.mod`.

| Command | What it does |
|---|---|
| `go build -trimpath -o dep-review ./cmd/dep-review` | The gate, as the build job of `gate.yml` builds it. `/dep-review` is in `.gitignore` |
| `gofmt -l .`, `go vet ./...`, `go test -race ./...` | Three of CI's checks. CI passes `-count=1 -timeout 20m` to `go test` |
| `./dep-review replay --dir internal/replay/testdata/records --now 2026-11-23T00:00:00Z` | Decides recorded pull requests offline, one line each, then totals |

- Network access in tests is behind an interface with a recorded fixture under `testdata/` (spec
  section 9). Live tests and fixture recorders are opt-in through environment variables:
  `DEP_REVIEW_LIVE=1` and the others named in each package's `live_test.go`, `fixture_test.go` and
  `recorded_test.go`. Tests that need `git`, `npm` or `go` on `PATH` skip without it.
- `classify`, `fetch`, `review`, `publish`, `refresh` and `reread` are run by the job of `gate.yml`
  with the same name and read that job's environment. `replay` is the one subcommand no job runs.

## CI and release

- `.github/workflows/ci.yml` runs on pull requests and pushes to `main`. Job `go` calls sadbox/ci's
  `go.yml`: gofmt, go vet, `go test -race`, golangci-lint and govulncheck, on linux/amd64 and
  linux/arm64, with the Go of `go.mod`. Job `lint` calls sadbox/ci's `lint.yml`: actionlint,
  zizmor, shellcheck (whichever apply) and `gh actions-lock --verify`, with `testdata/` left out.
- No workflow runs on a tag and nothing is published: the product is `gate.yml` at a commit. A
  caller pins it by the commit of a release tag
  (`uses: sadbox/dep-review/.github/workflows/gate.yml@<40 hex> # vX.Y.Z`), and every job of a
  caller's run uses the binary that run's build job built from that same commit. A caller pinned
  that way runs nothing from `main` until its pin moves.
- A Dependabot pull request that moves that pin in a caller can merge with nothing of the update
  read and no age. In the README's words, a gate release reaches every caller unread, and no pull
  request runs the new gate before it merges. A release that changes `gate.yml`'s inputs or secrets
  has to be a new major. On v0 there is none, and the owner's ruling is deliberate (spec amendment
  86): a release whose change a caller may leave undone (an optional input or secret) stays on v0
  and goes to every caller in a pull request of the owner's that moves the pin and makes the
  caller's change with it. One a caller must make is not released on v0: it waits for v1, where
  the pin goes to a person (amendment 87).
  See
  [The owner's own workflows](README.md#the-owners-own-workflows).
- This repository runs the gate on itself (`.github/workflows/dep-review.yaml`): its own Dependabot
  pull requests (Go modules and Actions) are decided by the release of `gate.yml` that workflow pins,
  not by the code on the branch. See [What it does not catch](README.md#what-it-does-not-catch).
- `examples/` holds the workflows a caller copies: two it needs, and `dep-review-look-again.yaml`,
  which is optional. The rest of a caller's setup is in
  [Using it in a repository](README.md#using-it-in-a-repository).

## Conventions

- **The spec decides.** `docs/v0.2-spec.md` calls itself the single source of truth. The amendments
  in its section 11 override sections 1 to 10 where they differ, and code comments cite them by
  number. Tests hold the documents and the code together: `defaults.json` and the spec's section 5
  block (`TestDefaultsAreTheSpecs`), the commands in `gate.yml` and each subcommand's flags
  (`TestGateInvocations`), `examples/dep-review.yaml` and `gate.yml`'s inputs and secrets
  (`TestInputs`, `TestSecretsExplicit`), `prompt.md` and the veto categories in `internal/veto`.
- **The default outcome is a person.** Anything the gate does not recognise goes to a person, and it
  never gets a detector of its own. Deterministic code does not try to understand what a
  dependency's code does: no reachability analysis, no attribution, no build simulation.
- **The decision is `internal/allow`**, with four invariants that each have a unit test there (spec
  section 2): no model output makes a decision more permissive than "no veto"; a fact that is false
  or was never gathered is `person`, one whose source did not answer is `wait`, and only a fact that
  holds contributes to `merge`; `Decide` is a pure function of facts, policy and time, with no I/O;
  reasons come from a closed set of constants (`reasons.go`), never from free text.
- **Facts come from the base and head manifests**, never from a pull request's title, body or
  labels, or from Dependabot's metadata.
- **Input is read by the real tool or a vetted library** (spec section 6). Where neither exists, the
  gate matches an exact anchored line shape and sends anything else to a person. It has no YAML,
  TOML, Dockerfile or JavaScript parser of its own. Spec section 12 lists every reader written by
  hand and what a mismatch ends in, which is never a merge.
- **One requirement in `go.mod`**, `golang.org/x/mod`. The GitHub client (`internal/gh`) and the
  model client (`internal/veto`) are this repository's code on the standard library.
- **Workflow pins.** `gate.yml` pins actions by tag, and `.github/workflows/actions.lock` records
  their commits; `gh actions-lock` writes that file, and it is not edited by hand. `ci.yml` and
  `examples/dep-review.yaml` pin reusable workflows by commit with the version in a comment, the
  one form the gate reads when Dependabot moves such a pin (`TestOwnWorkflowPinIsTheExamples`).
- **Fixtures.** `internal/facts/actions/testdata/record.sh` records GitHub's answers from public
  third-party repositories only, and nothing in them is edited by hand: a test overrides what it
  needs to differ. A new binary file is declared in `.gitattributes` in the pull request that adds
  it, or CI's lint fails.

## Easy to get wrong

- **The trust layout of `gate.yml`.** The comment at its top states it, as what "every change here
  must keep", and `cmd/dep-review/workflow_test.go` pins it literally: a change that moves a secret,
  drops a verification, widens a permission or adds a job has to change a test in the same commit.
  - Every job runs the gate built from the workflow's own commit, and checks it and every artifact
    another job made against sha256 sums passed as job outputs. No cache is restored.
  - `classify`, `fetch` and `refresh` hold a read-only token and no secret. They read what a pull
    request and its dependencies wrote and execute none of it.
  - `review` and `reread` hold `id-token: write` and nothing else. The model gets text in a request
    and has no tools.
  - `publish` alone has the gate app's token, a secret or an environment. It asks no model and puts
    no untrusted text in a shell. The rebase token, where a repository has one, is a user's: one step
    gets it under its own name, for the comment that asks Dependabot to rebase a held pull
    request, and it is never `GH_TOKEN`.
  - No `${{ }}` expression stands inside a `run:` script: a value reaches a shell through `env:`.
  - `TestNoContainers` fails on the words docker, podman, gvisor, runsc and sandbox anywhere in the
    file, a comment included.
- **What publish believes.** The facts, only about the pull request and head the identity proof
  covers: classify's on an event, its own run of the proof on a schedule. A verdict, only from a
  review job's own artifact or from a comment the gate app wrote on one of the repository's open
  Dependabot pull requests (its own or another's, for the same content key and reviewer
  fingerprint; a veto in any stands: spec amendment 91), never from `fetch` or `refresh`, which
  hand the review jobs only a list of reads to skip. The facts file has no member that says a model
  read an update.
- **The policy has no way in.** `config.Load` takes no argument and reads only the embedded
  `internal/config/policy/defaults.json`; nothing in a repository or a pull request changes a value.
  `replay` is the only reader of a policy file, and `cmd/dep-review/replay.go` the only file that
  imports `internal/replay` (`TestOnlyReplayReadsAPolicyWithoutFloors`).
- **`listed` and `own_workflows` grant.** A `listed` entry lets a publisher's major updates and new
  names merge, and only a listed image merges at all. An `own_workflows` entry grants a merge with
  nothing read and no age to that repository's reusable workflows and its actions, so it names one
  whole repository with its two numeric IDs. Every entry
  is public. The steps for a change are in [Configuration](README.md#configuration).
- **The model's question is hashed.** The prompt (`internal/veto/prompt.md`), the answer schema, the
  wording of the request, and `model` and `effort` make up a fingerprint (`Fingerprint` in
  `internal/veto/request.go`). A change to any of them makes every remembered verdict no answer and
  lets go of every remembered veto.
- **The gate's comment is its memory.** A hidden first line (`internal/land/comment.go`) keeps
  first-seen times, verdicts and vetoes between runs, and is believed only in a comment by the gate
  app. A line that is not exactly what the gate writes is no memory at all: first-seen times start
  again and no veto stands.
- **Third-party text has one way out to each place.** The comment: `internal/land/sanitize.go`. The
  job log: `logLine` in `cmd/dep-review/main.go`. Step outputs: `cmd/dep-review/output.go`. The
  model: the escaper in `internal/artifact/escape.go`. Commit statuses carry only the gate's words.
- **Timeouts and the four-hour bound.** publish does not decide on facts older than
  `land.MaxFactsAge`. A raised job timeout in `gate.yml` raises that bound with it
  (`TestFactsAgeCoversARun`), and the README and the spec state the figure.
- **`reread`'s condition and the federation rule.** The model is asked on `workflow_run` and
  `schedule` only. `gate.yml` says the `if:` of `reread` and the rule's list of events have to stay
  the same; the rule is step 7 of the caller's setup in the README.
- **A look-again run asks no model, whatever event starts it.** The `look_again` input (amendment
  88) runs `build` and `refresh` and keeps `classify`, `review` and `reread` out, each in its own
  condition (`TestLookAgain`). `build` never skips such a run for how the workflow run that started
  it ended: the look-again workflow's concurrency group keeps one run waiting, and a run that did
  nothing could take the place of the one that was needed. The caller's two workflows keep separate
  groups. `dep-review.yaml`'s queues every Dependabot and scheduled run of the repository in order
  (`queue: max`, amendment 91), and a look-again run in it would take a place in that queue on
  every push to the default branch.
- **The `go` line of `go.mod` is the gate's toolchain** in callers too: the build job compiles with
  it, and `fetch` and `refresh` install it to run the go command for the Go facts. They take npm
  from a pinned Node major, and the gatherer refuses an npm outside majors 9 to 11.
- **github.com only.** `internal/gh` stops when `GITHUB_API_URL` names another server.

## Code Review Rules

For whoever reviews a change here: Codex on a pull request, `codex-review`
before a push, or a person. The rest of this file is context for a review
too.

- **Findings only.** Do not change code, push commits or open pull requests.
- **Correctness first.** Wrong behaviour, an unhandled failure path, a race,
  a change that does not do what its description says. Style belongs to the
  linters.
- **Read past the diff:** the callers of what changed, the tests that cover
  it and the docs that describe it. A doc the change leaves wrong is a
  finding.
- **Check what the change assumes about an external API, tool or
  dependency** against its documentation or source, and say when you could
  not.
- **A behaviour change needs a test that fails without it.** Say when there
  is none.
- **What this file calls deliberate is not a defect.** If the decision
  itself looks wrong, raise it as a question.

## Where the detail lives

- [README](README.md): [Outcomes](README.md#outcomes), [Facts](README.md#facts),
  [Ecosystems](README.md#ecosystems), [Jobs](README.md#jobs),
  [What it does not catch](README.md#what-it-does-not-catch),
  [Trust boundaries](README.md#trust-boundaries), and [Layout](README.md#layout) for what each
  package is.
- [docs/v0.2-spec.md](docs/v0.2-spec.md): the decision table (section 4), the reading formats
  (section 6), what the model reads (section 7), the amendments (section 11), and every reader
  written by hand (section 12).
- `.github/workflows/gate.yml`: the trust layout in its first comment, and why each step is there.
- `internal/config/policy/defaults.json` for every setting, `internal/veto/prompt.md` for what the
  model is asked, `examples/` for what a caller's workflows pass.
