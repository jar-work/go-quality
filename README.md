# go-quality

A quality gate for Go modules, built for code written by AI agents: instead of reading every
line, the agent must pass deterministic checks that fail on their own.

```
goquality check
```

runs, in order:

| Check | Question it answers | How |
| --- | --- | --- |
| `arch` | Does each package import only what its layer allows? Is SQL kept out of Go code? | rules in `.quality.yaml` over `go list` |
| `security` | Vulnerable dependencies? Static-analysis findings? Committed secrets? Unsafe Dockerfiles, Kubernetes manifests or Helm charts? | govulncheck, gosec, gitleaks, hadolint, trivy |
| `test` | Do the tests pass? | `go test -coverprofile=coverage.out ./...` |
| `crap` | Which functions are complex *and* untested? | CRAP = complexity² × (1 − coverage)³ + complexity |
| `specs` | Does it do what the business asked? | `go test ./specs/...` once `.feature` files exist |
| `mutation` | Would the tests catch a bug? | gremlins, per package, against that package's thresholds |

Each check also runs on its own: `goquality crap`, `goquality mutation`, ... Use
`goquality check --skip mutation` for a fast local run and keep mutation for CI.

## Mutation testing without freezing the machine

Mutation testing builds and tests every mutant. Several runs at once (one per agent session, say)
have frozen a 16 GB laptop, so `goquality mutation` (and `check`, which runs it) protects the
machine:

- **One run at a time, machine-wide.** Before each gremlins invocation (one per package),
  goquality takes an exclusive `flock` on `mutation.lock` in the user's cache directory
  (`~/Library/Caches/goquality` on macOS, `~/.cache/goquality` on Linux) and then on
  `/tmp/goquality-<uid>/mutation.lock`, in that order (`GOQUALITY_LOCK_DIR` replaces both). Every
  session, directory and checkout takes the same locks, so two gremlins runs never overlap. There is no queue, though: a run with several packages takes the lock again
  for its next package right after releasing it, so a waiting run usually waits until the other
  run's last package, not one package. A waiting run prints who holds the lock (pid, directory,
  package, since when), a reminder every minute, and how long it waited once it gets it.
  `mutation.lock.info` next to the lock says who holds it and is informative only.
- **No stale locks, and none released early.** The kernel releases a flock when its holder
  exits, even when killed, so there is nothing to clean up. gremlins inherits the locked files,
  so if goquality is killed the lock stays held until gremlins and the tests it started finish.
  The waiting message then says that the pid it shows has exited and that the processes it
  started still hold the lock; `lsof <lock file>` lists them. Should one of them hang (a test
  that leaves a server running, say), kill it.
- **`--lock-timeout <duration>`** (`30m`, `1h`...) gives up with an error after waiting that long.
  The default, 0, waits as long as it takes. When a package times out, the packages that already
  ran are still reported, and the rest are listed as not run.
- **Only gremlins is serialized.** `goquality check` in another session still runs its tests,
  CRAP and security checks while a mutation runs: only the mutation step waits.
- **Background priority on macOS.** gremlins runs under `/usr/sbin/taskpolicy -b`: background QoS,
  efficiency cores only and throttled I/O, inherited by the builds and tests it starts, with
  `GOMAXPROCS` set to the number of efficiency cores (unless you set it). A heavy run is slower
  but the machine stays usable. Elsewhere, or without taskpolicy, it runs as before. Watch
  `Timed out` in the summary of the first runs: the coverage baseline that sizes each mutant's
  timeout also runs in the background, but I/O throttling varies with what you do meanwhile.
  A timed-out mutant counts as neither killed nor lived, so spurious timeouts inflate efficacy;
  raise `timeout-coefficient` if they appear.
- **Sessions that cannot reach the cache directory** (no home directory, a read-only one, a
  sandbox) still lock `/tmp/goquality-<uid>`, which every other run locks too, so they stay
  serialized with them; the fixed order rules out deadlocks. An existing lock file in a directory
  that cannot be written is locked read-only (flock does not need write access). goquality says
  when it could not use a directory: a session that can reach neither directory is not
  serialized with the others, and one that can reach no lock file at all runs unlocked with a
  warning rather than not at all.
- **Only what changed.** `--pkg <path>` (repeatable) mutates only those packages, named as a
  directory, an absolute path or an import path. A package in `.quality.yaml` is judged against
  its thresholds. Any other package is mutated in report-only mode, which shows its scores but
  never fails; the verdict then reads `Mutation: report only (not judged)`. Patterns (`./...`),
  paths outside the module, and a directory that contains configured packages are refused.
- **`--diff <ref>`** (gremlins' `--diff`) mutates only the lines changed since the merge base with
  a git ref, in the working tree. goquality guards against the ways gremlins' diff fails
  silently:
  - untracked Go files are invisible to `git diff`: the package fails until they are added
    (`git add -N` is enough);
  - a package with no change since the ref is not run (gremlins would mutate all of it) and
    passes, as does one whose changed lines hold no operator gremlins mutates, or only mutants
    that do not compile (`"a: " + s`);
  - untracked files and the mutant count are checked again after the wait for the lock, on the
    tree gremlins will mutate;
  - gremlins runs from the package directory, with a `git` wrapper first on its PATH: gremlins'
    own `git diff --merge-base <ref>` gets the settings it needs (`diff.relative`, the `a/` `b/`
    prefixes, no color, no context lines, no `GIT_DIFF_OPTS`, no external diff tool), whatever
    your gitconfig and environment say. Every other git command, including those your tests
    run, gets the real git with your settings untouched;
  - goquality counts the mutants the changed lines must produce, the way gremlins finds them,
    and fails the package when gremlins created fewer. A `.gremlins.yaml` that disables default
    mutators or excludes files (`exclude-files`) also does this: run without `--diff` then. One
    that enables extra mutators produces more, which is only a warning.

```
goquality mutation --pkg ./internal/payments --diff origin/main
```

goquality still never passes `--test-cpu` (see the false 100% below) and always runs gremlins
with `GOFLAGS=-count=1 -p=2`. There is no reason to call gremlins directly.

**Rolling it out.** Only goquality binaries that include the lock take it: a session still
running an older binary (or `go run ...@<older version>`) mutates without waiting. Reinstall or
bump the pinned version everywhere, while no mutation is running (`pgrep -fl "goquality
mutation"`).

## Install

goquality is a standalone binary. It is not added to your module's `go.mod`, so its own
dependencies never touch your build. Run a pinned version:

```
go run github.com/jar-work/go-quality/cmd/goquality@v1.0.0 check
```

or install it once with `go install github.com/jar-work/go-quality/cmd/goquality@v1.0.0`. Pin the
version in the Makefile or CI workflow that calls it.

The Go tools it runs (gremlins, gosec, govulncheck, gitleaks) are pinned in
`internal/tools/tools.go` and run with `go run pkg@version`: nothing to install. hadolint and
trivy are not Go programs and must be on PATH:

```
brew install hadolint trivy
```

In GitHub Actions use `hadolint/hadolint-action` and `aquasecurity/setup-trivy`. goquality fails
when one is missing and warns when its version differs from the pinned one. trivy downloads its
checks bundle on first use and caches it.

## Configuration

Everything has a default; a module without `.quality.yaml` still gets every generic check.
Unknown keys are an error, so a typo cannot silently disable a threshold.

```yaml
crap:
  max: 30                                   # default 30
  baseline: quality/crap-baseline.txt       # default

mutation:
  workers: 2                                # default 2; gremlins' default (one per CPU) can freeze a laptop
  timeout-coefficient: 10                   # default 10
  packages:                                 # only packages with real tests
    - path: ./internal/payments
      efficacy: 100                         # killed / (killed + lived), in %
      mutant-coverage: 75                   # mutants in tested code / all mutants, in %

arch:
  rules:                                    # regular expressions; {module} is the module path
    - package: '^{module}/utils$'
      deny: '^{module}/(handlers|middlewares)'
      reason: utils is a base layer
  inline-sql:                               # optional
    dirs: [handlers, middlewares]
    baseline: quality/inline-sql-baseline.txt

security:
  govulncheck: {disabled: false}
  gosec: {baseline: quality/gosec-baseline.txt}
  gitleaks: {baseline: quality/gitleaks-baseline.txt}   # scans the whole repository's history
  hadolint:
    baseline: quality/hadolint-baseline.txt # default
    level: warning                          # least severe level reported: error, warning, info, style
  trivy:
    baseline: quality/trivy-baseline.txt    # default
    severities: [MEDIUM, HIGH, CRITICAL]    # default
    targets:                                # paths relative to the module; default [.]
      - path: .
      - path: ../../charts/api              # a Helm chart outside the module...
        helm-values: [../../charts/values/prod.yaml]   # ...rendered with these values
  dockerignore: {baseline: quality/dockerignore-baseline.txt}   # rule GQ001

specs:
  dir: specs                                # default
```

In a repository with several modules, gitleaks scans the same history from each one. Enable it
in one module (or point every module's `gitleaks.baseline` at one shared file) and disable it in
the rest.

## Containers: hadolint and trivy

- **hadolint** lints every `Dockerfile`, `Dockerfile.*` and `*.Dockerfile` in the module: best
  practices (pinned base images, `COPY` over `ADD`, no `sudo`...) and ShellCheck on every `RUN`.
  Rules it should never report can go in a `.hadolint.yaml` with `ignored: [DL3018]`.
- **trivy config** checks the module and any extra targets for misconfigurations: Dockerfiles
  (an image running as root, secrets in `ENV`...), Kubernetes manifests and Helm charts
  (privilege escalation, writable root filesystem, missing seccomp...). A chart whose values
  live outside it must be given `helm-values`, or trivy silently skips the templates it cannot
  render.

They overlap on purpose: hadolint does not report an image that runs as root because it has no
`USER` (only an explicit `USER root`), and trivy does.

- **GQ001** (goquality's own rule, `security.dockerignore`): a `COPY .` or `ADD .` of the whole
  build context with no `.dockerignore` next to the Dockerfile (or `<Dockerfile>.dockerignore`).
  `.env` files and keys then end up in the image layers, even in a build stage the final image
  does not copy from. Neither hadolint nor trivy checks this. It assumes the build context is the
  Dockerfile's directory.

Neither checks the built image. Scanning it for vulnerable OS packages needs the image and a
vulnerability database, so it belongs in CI after `docker build` (`trivy image <ref>`), not in
this gate.

## The ratchet: thresholds go up, baselines go down

Adopting the gate must not require fixing everything first, and improvements must not be lost.

| What | Recorded in | Rule |
| --- | --- | --- |
| CRAP | `quality/crap-baseline.txt`: functions above the maximum and their score | `crap --update-baseline` removes entries and lowers scores; it **refuses** to add a function or raise a score |
| gosec | `quality/gosec-baseline.txt`: `<rule> <file>`, one line per accepted finding, with the reason in a comment | goquality reports entries that disappear (`FIXED`) so they can be removed |
| gitleaks | `quality/gitleaks-baseline.txt`: fingerprints, never secret values | a baseline entry for a real secret is not a fix: rotate it |
| hadolint, trivy, GQ001 | `quality/hadolint-baseline.txt`, `quality/trivy-baseline.txt`, `quality/dockerignore-baseline.txt`: `<rule> <file>`, with the reason in a comment | goquality reports entries that disappear (`FIXED`) |
| inline SQL | `quality/inline-sql-baseline.txt`: files | goquality reports files that no longer contain SQL |
| mutation | thresholds per package in `.quality.yaml` | goquality suggests raising a threshold once the score is 5 points above it |
| govulncheck | nothing | a reachable vulnerability is fixed by upgrading the dependency |

Adopting goquality in a module:

1. Add `.quality.yaml` with the rules the code already follows.
2. `goquality crap --init-baseline` records today's CRAP debt (it refuses if a baseline exists).
3. Record existing gosec and gitleaks findings, each with a reason.
4. Add mutation packages one at a time, at their current scores.

Lowering `crap.max` is a deliberate decision, not a regression: delete the baseline, lower the
maximum, run `--init-baseline`, and review the diff in the pull request.

## Lessons encoded here

Each of these happened while building the original scripts, and goquality now guards against it:

- **Test cache**: gremlins sizes timeouts from the test run. Cached tests take ~0s and every
  mutant times out. goquality runs with `-count=1` and fails runs dominated by timeouts.
- **False 100%**: gremlins' `--test-cpu` reaches the test binary as an unknown flag, every run
  exits 2, and every mutant counts as killed. goquality never passes it.
- **Thresholds ignored**: gremlins v0.6.0 exits 0 below its own thresholds. goquality enforces them.
- **Mutants that do not compile count as killed**: gremlins v0.6.0 calls a mutant NOT VIABLE only
  when `go test` exits 2; a build failure exits 1, so `"a: " - s` is KILLED. Efficacy can read a
  little high where most mutants are string concatenations.
- **Memory**: one gremlins worker per CPU, each compiling and testing, froze a 16 GB laptop.
  goquality defaults to 2 workers and `-p=2`.
- **`--diff` that checks nothing**: gremlins v0.6.0 compares `git diff` paths (relative to the
  repository root) with paths relative to the mutated package, so on a package every mutant is
  SKIPPED and the run passes; with an empty diff it mutates everything; it misses additions
  after the first in a diff fragment; and untracked files are not in the diff at all. goquality
  runs it from the package directory with the git settings it needs, skips unchanged packages,
  refuses untracked files, and checks that gremlins created every mutant the changed lines hold.
- **Concurrent runs**: several sessions mutating at once, some calling gremlins directly to target
  their diff, froze the laptop again. goquality now holds a machine-wide lock per gremlins run,
  runs it at background priority on macOS, and offers `--pkg` and `--diff`.
- **Baselines that hide regressions**: regenerating a baseline from scratch lets an agent absorb
  a new problem. `--update-baseline` only shrinks.

## For AI agents

Add this to the repository's `CLAUDE.md` (or equivalent):

```markdown
## Quality gate
- Before finishing, run `go run github.com/jar-work/go-quality/cmd/goquality@v1.0.0 check --skip mutation` in every module you changed. It must pass.
- If CRAP reports IMPROVED, run goquality's `crap --update-baseline` and commit the baseline with your change.
- Never add entries or raise values in `quality/*-baseline.txt`, and never lower thresholds in `.quality.yaml`.
- If mutation testing reports LIVED mutants in code you touched, write tests that kill them.
- Never call gremlins directly: use `goquality mutation --pkg <path> --diff <ref>` to mutate only the packages and lines you changed (`git add -N` new files first). goquality runs one mutation at a time on the machine; if it says it is waiting for the lock, wait. If it says the holder has exited, tell the user.
- A gitleaks finding means a secret was committed: stop and tell the user. Do not baseline it.
```

## Developing

goquality passes its own gate: `go run ./cmd/goquality check` from the repository root.
