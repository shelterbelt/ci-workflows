# ci-workflows

Shared GitHub Actions building blocks. Seven composite actions:

| Action | What it does |
|---|---|
| `gate` | Turns every job that `ci-ok` needs into one pass or fail |
| `changes` | Says whether a costly build is needed for the files that changed |
| `xcode-coverage` | Turns the coverage of an Xcode test run into a file that `coverage` reads |
| `test-count` | States how many tests ran and how many were skipped |
| `coverage` | Shows the coverage of a run, without ever failing it |
| `shellcheck` | Checks the shell scripts of a repository for errors |
| `go-test` | Tests one or more Go modules and shows only the failures |

## Referencing these actions

Use the `v1` tag:

```yaml
uses: shelterbelt/ci-workflows/gate@v1
```

The tag is for these actions only. Third-party actions stay pinned to a full
commit hash, with the version in a comment.

`v1` moves only after this repository's own `ci-ok` check passes, one caller has
passed with the new commit, and the owner approves. Until a change has been
through that, try it by referencing its full commit hash.

## gate

Each workflow ends in one job named `ci-ok`. It is the only check a branch rule
needs to require.

| Input | Required | Meaning |
|---|---|---|
| `needs` | yes | `${{ toJSON(needs) }}` |
| `allowed-skips` | no, default empty | Space-separated `job:output` pairs, where `output` is an output of the job named `changes` |

```yaml
  ci-ok:
    needs: [build, unit]
    if: always()
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions: {}
    steps:
      - uses: shelterbelt/ci-workflows/gate@v1
        with:
          needs: ${{ toJSON(needs) }}
```

Two rules the action cannot check for you:

- `needs` must name **every other job** in the workflow. A job left out is not
  gated.
- `ci-ok` must carry `if: always()`. Without it, a failed job makes `ci-ok`
  skip, and GitHub treats a skipped required check as passed.

The gate passes only when every needed job succeeded. A skipped job counts only
when the `changes` job explains it: the job is listed in `allowed-skips`,
`changes` succeeded, and the named output is exactly `false`. A failed or
cancelled job, any other skip, and an unreadable `needs` value all fail. Do not
use `continue-on-error`, which reports a failed job as successful.

## changes

| Input | Required | Meaning |
|---|---|---|
| `skip-regex` | yes | Extended regular expression, on one line. Build unless every changed file path matches it |

| Output | Meaning |
|---|---|
| `build` | `true` or `false` |

The job must check out with `fetch-depth: 0` and, on pull requests, keep the
default checkout (the merge commit). The action answers `true` whenever it
cannot be sure: tag pushes, manual runs, a new branch, a missing base commit,
no changed files, and a pattern that is empty, invalid or matches everything.
Renames count on both sides, so moving a source file into a skipped path still
builds.

After a push to a branch there is one condition more: the build is skipped only
when the previous push to that branch has a green run of the same workflow. A
run of that push that is still going, was cancelled, failed or does not exist
means `true`, so a green check on a documentation push rests on a run before it
that passed. A commit that got no push run of its own, such as a merge made with
`GITHUB_TOKEN`, does not count as passed. Pull requests are compared with their
base as before.

To read those runs the job needs `actions: read` besides `contents: read`.
Without it the action cannot ask, and a push always builds.

```yaml
  changes:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      contents: read
      # Reads the runs of the previous push. Without it, a push always builds.
      actions: read
    outputs:
      build: ${{ steps.changes.outputs.build }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - id: changes
        uses: shelterbelt/ci-workflows/changes@v1
        with:
          skip-regex: '(\.md$|^\.gitignore$)'

  app:
    needs: [changes]
    if: needs.changes.outputs.build == 'true'
    # ...

  ci-ok:
    needs: [changes, app]
    if: always()
    # ...
    steps:
      - uses: shelterbelt/ci-workflows/gate@v1
        with:
          needs: ${{ toJSON(needs) }}
          allowed-skips: app:build
```

Do not use a workflow-level `paths` filter for this. It stops the workflow from
starting, so the required check never appears.

A job that needs a skipped job is skipped too, so list it in `allowed-skips` as
well.

## xcode-coverage

Turns the coverage in the result bundle of an Xcode test run into an LCOV file,
which `coverage` can read. Use it on the macOS runner that ran the tests, with
`if: ${{ !cancelled() }}` so that a failed run is shown too.

| Input | Required | Meaning |
|---|---|---|
| `result-bundle` | yes | Path of the `.xcresult` of a test run made with `-enableCodeCoverage YES` and `-resultBundlePath` |
| `output` | yes | LCOV file to write |
| `exclude` | no, default empty | Extended regular expression on repository paths. Matching files are left out. Several expressions go on one line each |

```yaml
      - if: ${{ !cancelled() }}
        uses: shelterbelt/ci-workflows/xcode-coverage@v1
        with:
          result-bundle: ${{ runner.temp }}/tests.xcresult
          output: ${{ runner.temp }}/coverage/xcode.lcov
      - if: ${{ !cancelled() }}
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: coverage-xcode
          path: ${{ runner.temp }}/coverage/
          if-no-files-found: ignore
          retention-days: 1
```

Only files of the repository are listed. Files under `Pods/` and files in a folder
whose name ends in `Tests` are always left out, so that neither third-party code
nor the tests themselves count towards the figure.

It never fails a run. A missing result bundle, a report that cannot be read and a
report without a file of the repository give a warning and no file, and
`coverage` then answers `Coverage: no data` if nothing else was uploaded.

## test-count

Run it after the test step, with `if: ${{ !cancelled() }}` so that it also
reports after a failure. It prints one line to the log and the run summary:
`Tests ran: 12, skipped: 1 (go)`.

| Input | Required | Meaning |
|---|---|---|
| `format` | yes | `junit` (JUnit XML), `jest` (the file of `jest --json`), `go` (events of `go test -json`), `xcresult` (an Xcode result bundle) or `number` |
| `path` | yes | Report files, one path or glob per line. For `number`, the number itself |
| `outcome` | yes | `${{ steps.<id>.outcome }}` of the step that ran the tests |
| `label` | no, default empty | What was tested, shown in brackets |

```yaml
      - name: Run the tests
        id: test
        run: go test -json ./... >"$RUNNER_TEMP/tests.json"
      - if: ${{ !cancelled() }}
        uses: shelterbelt/ci-workflows/test-count@v1
        with:
          format: go
          path: ${{ runner.temp }}/tests.json
          outcome: ${{ steps.test.outcome }}
          label: go
```

Counts from several files are added up. Skipped tests are shown separately and
are never counted as run.

Zero tests is a normal answer only when the test step succeeded: an empty or
missing report then prints `Tests ran: 0, skipped: 0` and passes. After any
other outcome, a report without tests or no report at all fails the step, and so
does a report that cannot be read. A crash is never shown as a run without
tests.

## coverage

Collects the coverage files of the run, merges them with
[octocov](https://github.com/k1LoW/octocov) (a fixed release, checked against its
checksum), and shows one figure: in the log, in the run summary, and in one
comment on the pull request that each new push replaces. Once the default branch
has run, the figure is compared with it. There is no threshold, no history page
and no outside account.

| Input | Required | Meaning |
|---|---|---|
| `pattern` | no, default `coverage-*` | Shell pattern for the names of the artifacts that hold coverage files |
| `exclude` | no, default empty | octocov path patterns to leave out, one per line |
| `github-token` | no, default the job token | Reads the artifacts and writes the comment |

Each test job uploads its raw coverage files (LCOV, JaCoCo XML, Cobertura, Go
profiles), and nothing else, as an artifact:

```yaml
      - if: ${{ !cancelled() }}
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: coverage-go
          path: ${{ runner.temp }}/coverage/
          if-no-files-found: ignore
          retention-days: 1
```

One job named `coverage` then reports them. It runs on Linux x86_64 and runs no
code of the change, so it alone holds the permission to write a comment:

```yaml
  coverage:
    needs: [unit]
    if: ${{ !cancelled() }}
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      contents: read
      pull-requests: write
      actions: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: shelterbelt/ci-workflows/coverage@v1
```

List `coverage` in `ci-ok.needs` like every other job; it needs no entry in
`allowed-skips`. It does not turn a run red: without coverage files it prints
`Coverage: no data`, and every problem inside it, such as a failed download or a
pull request from a fork that cannot be commented on, is only a warning.
Collecting the files is stopped after 150 seconds and octocov after 90, so a
stall is a warning too, before the job's own limit of five minutes.

## shellcheck

Runs [shellcheck](https://www.shellcheck.net) over the shell scripts of the
repository, from a pinned image in a container without network that only reads
the files. It takes no input.

It checks every tracked `*.sh` file and every tracked file whose first line names
`sh` or `bash`, with or without `env`. Scripts for zsh or another language are
left out unless their name ends in `.sh`, and so are untracked files and links to
folders. The log states how many files it took: `Shell files checked: 12`.

Only findings of the level `error` turn it red; warnings and notes do not. Finding
no shell file at all is also a failure, so that a check that looked at nothing
cannot pass, and so is an image that cannot be pulled after three tries.

```yaml
  shell:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: shelterbelt/ci-workflows/shellcheck@v1
```

## go-test

Runs `go test -json ./...` with a coverage profile in each module it is given.
The log shows the output of the failing tests and the build errors only. Every
module is tested, also after one has failed, and the step is red when any of them
failed. A module without tests passes.

| Input | Required | Meaning |
|---|---|---|
| `modules` | yes | One folder or pattern per line, relative to the repository root, such as `cli` or `modules/*/`. Each matching folder must hold a `go.mod` |

For a module in a folder named `<name>` it leaves two files:

| File | Content |
|---|---|
| `$RUNNER_TEMP/tests/<name>.json` | The events of `go test -json`, which `test-count` reads in format `go` |
| `$RUNNER_TEMP/coverage/<name>.out` | The coverage profile, to upload for `coverage` |

It tests nothing and fails when the list is empty, a line matches no folder, a
folder has no `go.mod` or lies outside the repository, or two modules have the
same folder name, because one report would replace the other. For the same reason
call it once in a job, with all the modules.

It does not set up Go. The caller does, and sets `GOWORK` for the whole job when
it needs it.

```yaml
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    permissions:
      contents: read
    env:
      GOWORK: 'off'
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0
        with:
          go-version: '1.26.x'
      - id: test
        uses: shelterbelt/ci-workflows/go-test@v1
        with:
          modules: |
            cli
            modules/*/
      - if: ${{ !cancelled() }}
        uses: shelterbelt/ci-workflows/test-count@v1
        with:
          format: go
          path: ${{ runner.temp }}/tests/*.json
          outcome: ${{ steps.test.outcome }}
          label: go
      - if: ${{ !cancelled() }}
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: coverage-go
          path: ${{ runner.temp }}/coverage/
          if-no-files-found: ignore
          retention-days: 1
```

## Working on this repository

```bash
for t in tests/test-*.sh; do bash "$t" || break; done
```

The workflow runs these tests, `actionlint` and `zizmor`. It also runs the
actions that work on Linux the way a caller would: `shellcheck` on the scripts of
this repository, and `go-test` on a small module it makes, counted with
`test-count`. Its own `ci-ok` does not use `./gate`, so that a broken gate cannot
approve itself. `xcode-coverage` is tested with a stand-in for `xcrun`; a real
run is proven by a caller before the tag moves.

This repo shows no coverage figure, because it holds shell scripts and workflow
actions, not application code.
