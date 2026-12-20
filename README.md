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

For TypeScript projects, the same repository ships `tsquality`: see
[TypeScript projects](#typescript-projects-tsquality). For Python projects it ships `pyquality`:
see [Python projects](#python-projects-pyquality).

## Mutation testing without freezing the machine

Mutation testing builds and tests every mutant. Several runs at once (one per agent session, say)
have frozen a 16 GB laptop, so `goquality mutation` (and `check`, which runs it) protects the
machine:

- **One run at a time, machine-wide.** Before each gremlins invocation (one per package),
  goquality takes an exclusive `flock` on `mutation.lock` in the user's cache directory
  (`~/Library/Caches/goquality` on macOS, `~/.cache/goquality` on Linux; `GOQUALITY_LOCK_DIR`
  overrides it). Every session, directory and checkout uses the same lock, so two gremlins runs
  never overlap. If the lock file cannot be created, mutation fails with an error saying so.
  There is no queue, though: a run with several packages takes the lock again
  for its next package right after releasing it, so a waiting run usually waits until the other
  run's last package, not one package. A waiting run prints who holds the lock (pid, directory,
  package, since when), a reminder every minute, and how long it waited once it gets it.
  `mutation.lock.info` next to the lock says who holds it and is informative only.
- **No stale locks, and none released early.** The kernel releases a flock when its holder
  exits, even when killed, so there is nothing to clean up. gremlins inherits the locked file,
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

## TypeScript projects: tsquality

`tsquality` is the same gate for a TypeScript project (a Vite/React frontend, say), built from the
same pieces: baselines that only shrink, thresholds per target, and the machine-wide mutation lock.
Run it from the directory that holds `package.json`:

```
tsquality check
```

runs, in order:

| Check | Question it answers | How |
| --- | --- | --- |
| `typecheck` | Does the code type-check? Vite and Vitest strip types without checking them. | `tsc -b --noEmit` with the project's TypeScript |
| `suppressions` | Where does the code switch the checks off? | explicit `any`, `as unknown as` / `as any as` casts, `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck`, `eslint-disable*`, against a baseline |
| `security` | Vulnerable dependencies? Unsafe code? Committed secrets? Unsafe Dockerfiles? | osv-scanner on the lockfile, tsquality's code rules, gitleaks, hadolint, trivy, GQ001 |
| `test` | Do the tests pass? | `vitest run` with coverage (Istanbul JSON) |
| `crap` | Which functions are complex *and* untested? | the same CRAP as goquality, per function |
| `mutation` | Would the tests catch a bug? | Stryker with its Vitest runner, per target, against that target's thresholds |

```
go install github.com/jar-work/go-quality/cmd/tsquality@v1.1.0
```

It needs Node.js. The project needs Vitest and a coverage provider
(`npm install --save-dev @vitest/coverage-v8@<vitest version>`), and, for mutation testing,
Stryker as devDependencies (`npm install --save-dev @stryker-mutator/core@10.1.1
@stryker-mutator/vitest-runner@10.1.1`): Stryker loads the project's own Vitest, so it cannot run
from a cache the way the Go tools do. tsquality warns when Stryker's version is not the pinned one.
osv-scanner runs with `go run`, pinned like the Go tools, so `go` must be on PATH as well.

### What is analyzed

`source.include` (default `src`) selects the TypeScript and JavaScript files; tests (`*.test.*`,
`*.spec.*`, `__tests__`, `__mocks__`), stories and declaration files are always left out, and
`source.exclude` adds glob patterns (`src/test/**`). The same files are scored for CRAP, checked
for suppressions and unsafe code, and mutated.

tsquality parses them with its own analyzer (embedded in the binary) and a pinned TypeScript
(6.0.3), installed once with npm in the user's cache (`~/Library/Caches/goquality/typescript-6.0.3`),
whatever TypeScript the project uses: TypeScript 7 has no JavaScript API. `TSQUALITY_TYPESCRIPT`
points at an installed `typescript` package instead (offline machines).

### CRAP in TypeScript

Complexity is cyclomatic: 1 plus one per `if`, `for`, `for in`, `for of`, `while`, `do`, `case`
(not `default`), `catch`, `?:`, `&&`, `||`, `??`, `&&=`, `||=` and `??=`. As in goquality, a
function nested in another counts toward the outermost one: a React component's handlers and
effects add to the component. Moving logic out of a component (a hook, a module function) is what
lowers its score.

Functions are named by where they are defined: `Component`, `Store.load`, `api.get`,
`default` (an anonymous default export), `(anonymous)` (`#2`, `#3`... when a file has several).
The baseline key is `<file>:<name>`.

Coverage is statement coverage from Vitest's Istanbul JSON report, written to
`node_modules/.cache/tsquality/coverage` (always ignored by git). A file no test loads counts as
0% covered.

### Code rules

| Rule | Reports |
| --- | --- |
| `dangerously-set-inner-html` | `dangerouslySetInnerHTML`, in JSX or in a props object |
| `raw-html` | `innerHTML`/`outerHTML` assignments, `insertAdjacentHTML`, `createContextualFragment`, `document.write` |
| `eval` | `eval`, `new Function`, `setTimeout`/`setInterval` with a string |
| `postmessage-wildcard` | `postMessage(data, "*")` |
| `javascript-url` | string literals starting with `javascript:` |
| `public-env-secret` | `import.meta.env.X` / `process.env.X`, and `.env` files, where X is public (`VITE_`, `REACT_APP_`, `NEXT_PUBLIC_`, `PUBLIC_`, `EXPO_PUBLIC_`) and named like a secret (`SECRET`, `PASSWORD`, `PRIVATE`, `CREDENTIAL`): the bundler publishes it |
| `production-sourcemap` | `build.sourcemap: true` or `"inline"` in `vite.config.*`: the source is published next to the bundle |

Findings are recorded in `quality/code-security-baseline.txt` as `<rule> <file>`, with the reason
in a comment, like gosec's.

### Mutation testing with Stryker

Stryker takes the same machine-wide lock as gremlins: one mutation run at a time on the machine,
Go or TypeScript. It runs under `taskpolicy -b` on macOS, with `mutation.concurrency` test runners
(default 2; Stryker's default is one per CPU). tsquality writes Stryker's configuration for each
run and ignores the project's own: thresholds come from `.quality.yaml`, where targets are
directories or files:

```
tsquality mutation --target src/utils --diff origin/main
```

- `--target <path>` (repeatable) mutates only that directory or file; one that is not configured
  is reported without failing, and one that contains configured targets is refused.
- `--diff <ref>` mutates only the lines added or changed since the merge base with the ref
  (Stryker's `file:from-to` ranges), and whole files git does not track yet. A target with
  nothing changed does not run.
- Efficacy and mutant coverage are computed as for gremlins: killed / (killed + survived), and
  mutants that ran / all mutants that ran or had no test. Surviving mutants and those no test
  covers are both listed, with file, line and replacement.
- Without `mutation.typescript-checker`, mutants that would not type-check still run (Vitest does
  not type-check) and may survive. Turning it on discards them, at the cost of a slower run
  (`npm install --save-dev @stryker-mutator/typescript-checker@10.1.1`).
- Stryker works in `.stryker-tmp` in the project and removes it after a run: add it to
  `.gitignore`.

### Configuration

```yaml
source:
  include: [src]                            # default [src]
  exclude: ['src/test/**']                  # added to the built-in exclusions

typecheck: {disabled: false}
suppressions: {baseline: quality/suppressions-baseline.txt}   # default

crap:
  max: 30                                   # default 30
  baseline: quality/crap-baseline.txt       # default

mutation:
  concurrency: 2                            # default 2
  timeout-factor: 1.5                       # default 1.5 (Stryker's timeoutFactor)
  timeout-ms: 5000                          # default 5000 (Stryker's timeoutMS)
  typescript-checker: false                 # default false
  targets:
    - path: src/utils                       # a directory or a file
      efficacy: 100
      mutant-coverage: 80

security:
  osv: {baseline: quality/osv-baseline.txt}                    # needs the network
  code: {baseline: quality/code-security-baseline.txt}
  gitleaks: {baseline: quality/gitleaks-baseline.txt}
  hadolint: {level: warning}
  trivy: {targets: [{path: .}]}
  dockerignore: {}
```

Go settings (`gosec`, `mutation.packages`, `arch`...) are refused, as are unknown keys.

### Adopting tsquality in a project

1. `tsquality crap --init-baseline` and `tsquality suppressions --init-baseline` record today's
   debt (they refuse when a baseline exists).
2. Record existing osv-scanner and code findings in their baselines, each with a reason. A
   vulnerability with a fixed version is better fixed (`npm update`, or an `overrides` entry for a
   transitive dependency).
3. Add mutation targets one at a time, at their current scores.

`--update-baseline` on `crap` and `suppressions` records improvements and refuses to add or raise
entries.

## Python projects: pyquality

`pyquality` is the same gate for a Python project (a FastAPI service, say): baselines that only
shrink, thresholds per target, and the machine-wide mutation lock. Run it from the directory that
holds `pyproject.toml` or `requirements.txt`:

```
pyquality check
```

runs, in order:

| Check | Question it answers | How |
| --- | --- | --- |
| `format` | Is the code formatted? | `ruff format --check` |
| `lint` | Does ruff find problems? | `ruff check` with the project's ruff configuration, against a baseline |
| `typecheck` | Does the code type-check? | mypy with the project's configuration on `source.include`, against a baseline |
| `suppressions` | Where does the code switch the checks off? | `# type: ignore`, `# pyright: ignore`, `# noqa`, `# nosec`, `# pragma: no cover`, `# pragma: no mutate`, `# mypy: ignore-errors` and `# mypy: disable-error-code`, explicit `typing.Any` and `typing.cast`, against a baseline |
| `security` | Vulnerable dependencies? Unsafe code? Committed secrets? Unsafe Dockerfiles? | osv-scanner on the packages installed in the virtualenv, ruff's `S` (bandit) rules whatever the project selects, gitleaks, hadolint, trivy, GQ001 |
| `test` | Do the tests pass? | pytest under coverage |
| `coverage` | Do the tests run the lines that changed? | the share of the lines changed since `--diff <ref>` that ran, against `coverage.changed-lines` |
| `crap` | Which functions are complex *and* untested? | the same CRAP as goquality, per function |
| `mutation` | Would the tests catch a bug? | mutmut, per target, against that target's thresholds |

```
go install github.com/jar-work/go-quality/cmd/pyquality@v1.2.0
```

The tools run from the project's virtualenv (`python:` in `.quality.yaml`, default
`.venv/bin/python`), as `python -m <tool>`, so they import the project and its dependencies.
Install them there at the versions pyquality is pinned to, from a `requirements-dev.txt`:

```
ruff==0.17.8
mypy==2.5.0
pytest==9.2.0
coverage==7.18.0
mutmut==3.10.0
```

```
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-dev.txt
```

pyquality fails when one is missing and warns when its version differs from the pinned one.
osv-scanner runs with `go run`, so `go` must be on PATH. pyquality starts no database or other
service: tests that need one bring their own fixture (see [Mutation testing with
mutmut](#mutation-testing-with-mutmut) for how mutation leaves them out).

### What is analyzed

`source.include` (default `src`) selects the Python files; tests (`tests/`, `test_*.py`,
`*_test.py`, `conftest.py`), hidden directories, virtualenvs, `build`, `dist` and `mutants` are
always left out, and `source.exclude` adds glob patterns. The same files are scored for CRAP,
checked for suppressions and unsafe code, and mutated. `format` and `lint` run on the whole
project, as ruff's own configuration selects.

pyquality reads them with its own analyzer (embedded in the binary, standard library only), run
by the virtualenv's Python. It only reports facts: functions, their ranges and complexity, which
of them mutmut mutates, and the suppressions.

Complexity is cyclomatic: 1 plus one per `if`, `elif`, `for`, `while`, `except`, conditional
expression, extra operand of `and`/`or`, comprehension and its `if`s, and `case` (but a `case _`).
A function nested in another counts toward the outermost one. Functions are named
`function`, `Class.method` (`#2`... for a repeated name); the baseline key is `<file>:<name>`.
Coverage is line coverage from coverage.py's JSON report, kept in the virtualenv
(`.venv/.cache/pyquality`) whatever the project's own coverage settings write.

### Coverage of the changed lines

`pyquality coverage --diff origin/main` (and `check --diff origin/main`) measures the lines of the
source added or changed since the merge base with the ref, plus files git does not track yet,
and fails below `coverage.changed-lines` (default 80%). Lines that do not run (blank, comments,
`else:`) do not count. A statement that spans several lines (a wrapped call, a `def` or `if`
header split over lines) counts once, at its first line, as coverage.py records it: changing any
of its lines counts as changing that statement. The lines no test ran are listed. A changed file coverage has no data for
(omitted in the project's coverage settings) counts as not run. Without `--diff` only the total
is reported.

### Mutation testing with mutmut

mutmut takes the same machine-wide lock as gremlins and Stryker: one mutation run at a time on
the machine, Go, TypeScript or Python. It runs under `taskpolicy -b` on macOS, always with
`--max-children` set to `mutation.workers` (default 2; mutmut's default is one per CPU), and in a
copy of the project (the files git lists, without the virtualenv), so its `mutants/` directory
never appears in the worktree. pyquality writes mutmut's configuration for each run and refuses a
project that configures mutmut itself (`[tool.mutmut]`, or `[mutmut]` in `setup.cfg`).

```
pyquality mutation --target app/variants.py --diff origin/main
```

- `--target <path>` (repeatable) mutates only that directory or file; one that is not configured
  is reported without failing, and one that contains configured targets is refused.
- `--diff <ref>` mutates only the functions that contain a line changed since the merge base with
  the ref, and whole files git does not track yet. A target with nothing changed does not run.
- Tests marked `db` never run against mutants: they are slow and belong to the gate. Mark every
  test that needs a database (`@pytest.mark.db`, or `pytestmark` in its module) and register the
  marker in the pytest configuration.
- Efficacy and mutant coverage are computed as for gremlins. Surviving mutants are listed with
  file, line and the change (the first 20); mutants no test covers are grouped per function.

mutmut leaves some code alone, and pyquality says so instead of passing quietly:

- **Decorated functions are not mutated** (but for `@staticmethod` and `@classmethod`): a FastAPI
  route, a pytest fixture, anything under `@lru_cache`. Keep the logic in a plain function and
  keep the route thin: with `--diff`, a changed decorated function is listed as `not mutated`.
- Module-level code, methods of nested classes and of `Protocol` classes, functions inside `if`
  or `try` blocks, `len()`/`isinstance()` calls and type annotations are not mutated either.
  Changed module-level lines are listed as `not mutated`.
- pyquality selects mutants by the names mutmut gives them. When mutmut creates no mutant for a
  selected function that has code it mutates, the target fails: the names did not match, and
  nothing was checked. A function under `# pragma: no mutate` may have none.

### Configuration

```yaml
python: .venv/bin/python                    # default
source:
  include: [app]                            # default [src]
  exclude: ['app/generated/**']             # added to the built-in exclusions

format: {disabled: false}
lint: {baseline: quality/ruff-baseline.txt}                    # default
typecheck: {baseline: quality/mypy-baseline.txt}               # default
suppressions: {baseline: quality/suppressions-baseline.txt}    # default

coverage:
  changed-lines: 80                         # default 80 (percent)

crap:
  max: 30                                   # default 30
  baseline: quality/crap-baseline.txt       # default

mutation:
  workers: 2                                # default 2 (mutmut's --max-children)
  timeout-multiplier: 15                    # default 15 (mutmut's timeout_multiplier)
  timeout-constant: 1                       # default 1 (seconds)
  process-isolation: fork                   # default fork; forkserver or spawn when fork crashes
  targets:
    - path: app/variants.py                 # a directory or a file
      efficacy: 100
      mutant-coverage: 80

security:
  osv: {baseline: quality/osv-baseline.txt}                    # needs the network
  code: {baseline: quality/code-security-baseline.txt}
  gitleaks: {baseline: quality/gitleaks-baseline.txt}
  hadolint: {level: warning}
  trivy: {targets: [{path: .}]}
  dockerignore: {}
```

Go and TypeScript settings (`gosec`, `mutation.packages`, `mutation.concurrency`...) are refused,
as are unknown keys.

### Adopting pyquality in a project

1. Add `requirements-dev.txt` with the pins above, create the virtualenv, and add `.venv/` to
   `.gitignore`. Select ruff's rules in `pyproject.toml` (`[tool.ruff.lint] select = [...]`) and
   configure mypy there too; pyquality uses that configuration.
2. Run `ruff format` once and commit the result, or disable `format`.
3. `pyquality lint --init-baseline`, `pyquality typecheck --init-baseline`, `pyquality
   suppressions --init-baseline` and `pyquality crap --init-baseline` record today's debt (they
   refuse when a baseline exists).
4. Record existing osv-scanner and code findings in their baselines, each with a reason. A
   vulnerability with a fixed version is better fixed.
5. Mark the tests that need a database `db`, then add mutation targets one at a time, at their
   current scores.

`--update-baseline` on `lint`, `typecheck`, `suppressions` and `crap` records improvements and
refuses to add or raise entries.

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

In a TypeScript project:

```markdown
## Quality gate
- Before finishing, run `tsquality check --skip mutation` from the project root. It must pass.
- If CRAP reports IMPROVED, run `tsquality crap --update-baseline`; if suppressions report FIXED, run `tsquality suppressions --update-baseline`. Commit the baselines with your change.
- Never add `any`, `as unknown as`, `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck` or `eslint-disable` to pass a check: type the value or fix the code.
- Never add entries or raise values in `quality/*-baseline.txt`, and never lower thresholds in `.quality.yaml`.
- If mutation testing reports SURVIVED or NO COVERAGE mutants in code you touched, write tests that kill them.
- Never call Stryker directly: use `tsquality mutation --target <path> --diff <ref>`. It shares goquality's machine-wide lock; if it says it is waiting for the lock, wait.
- A gitleaks or public-env-secret finding means a secret is exposed: stop and tell the user. Do not baseline it.
```

In a Python project:

```markdown
## Quality gate
- Before finishing, run `pyquality check --skip mutation --diff origin/main` from the project root. It must pass.
- If lint, typecheck or suppressions report FIXED, or CRAP reports IMPROVED, run that check with `--update-baseline` and commit the baseline with your change.
- Never add `# type: ignore`, `# noqa`, `# nosec`, `# pragma: no cover`, `# mypy: ignore-errors`, `Any` or `cast` to pass a check: type the value or fix the code.
- Never add entries or raise values in `quality/*-baseline.txt`, and never lower thresholds in `.quality.yaml`.
- Never loosen the ruff, mypy or coverage settings in `pyproject.toml` (ignores, excludes, omits) to pass a check.
- Keep logic in plain functions and routes thin: mutmut does not mutate decorated functions.
- If mutation testing reports SURVIVED or NO COVERAGE mutants in code you touched, write tests that kill them.
- Never call mutmut directly: use `pyquality mutation --target <path> --diff <ref>`. It shares goquality's machine-wide lock; if it says it is waiting for the lock, wait.
- A gitleaks finding means a secret was committed: stop and tell the user. Do not baseline it.
```

## Developing

goquality passes its own gate: `go run ./cmd/goquality check` from the repository root.

`cmd/goquality`, `cmd/tsquality` and `cmd/pyquality` share `internal/shared` (steps, verdicts,
reports, the CRAP and generated-baseline workflows, the container and gitleaks checks), the
baselines in `internal/findings` and `internal/crap`, the lock, and `internal/gitdiff` (the lines
changed since a ref). tsquality's analyzer is `internal/tsanalysis/analyzer.js` and pyquality's
is `internal/pyanalysis/analyzer.py`: they only report facts (functions, ranges, complexity,
marks); every decision is made in Go. pyquality's tests that run the analyzer need `python3`
(3.12 or later) on PATH and are skipped without it.
