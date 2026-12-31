# ci-workflows

Shared GitHub Actions building blocks: eleven composite actions, and the
[Renovate presets](#renovate-presets).

| Action | What it does |
|---|---|
| `gate` | Turns every job that `ci-ok` needs into one pass or fail |
| `changes` | Says whether a costly build is needed for the files that changed |
| `xcode-coverage` | Turns the coverage of an Xcode test run into a file that `coverage` reads |
| `test-count` | States how many tests ran and how many were skipped |
| `coverage` | Shows the coverage of a run, without ever failing it |
| `shellcheck` | Checks the shell scripts of a repository for errors |
| `go-test` | Tests one or more Go modules and shows only the failures |
| `security-scan` | Scans a change for vulnerable dependencies, unsafe settings and code, and faults in scripts and workflows |
| `security-report` | Turns the scans and GitGuardian's result into one verdict |
| `security-comment` | Writes that report as one pull request comment |
| `xcode-analyze` | Runs Xcode's static analyzer and hands its findings to the report |

## Referencing these actions

Use the `v1` tag:

```yaml
uses: shelterbelt/ci-workflows/gate@v1
```

The tag is for these actions and the Renovate presets only. Third-party actions
stay pinned to a full commit hash, with the version in a comment.

`v1` moves only after this repository's own `ci-ok` check passes, one caller has
passed with the new commit, and the owner approves. Until a change has been
through that, try it by referencing its full commit hash. The same holds for a
new action: it is there at `@v1` only once `v1` has moved to a commit that has it.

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

## security-scan

Scans the commit that is checked out, and the commit it is compared with, and
leaves one result file per scanner on the runner for `security-report`. It does
not upload them.

| Scanner | What it reads |
|---|---|
| Trivy | Lockfiles and Python requirements for known vulnerabilities, Dockerfiles and Terraform for unsafe settings |
| Own rules | Compose files and Compose templates for unsafe settings, Terraform port blocks that open SSH to every address |
| shellcheck | Every tracked `*.sh` file and every file whose first line names `sh` or `bash` |
| zizmor | Workflows, actions and Dependabot settings |
| mobsfscan | Objective-C and Swift files, for known unsafe patterns |
| Semgrep `p/default` | Code, with `code-rules: true` only; its secret rules are left out |

A change is compared with the base of the pull request, and a push with the last
commit where this job passed (see [How a push is judged](#how-a-push-is-judged)).
A weekly or manual run compares nothing: `security-report` judges it against the
baseline.

A comment in a file cannot switch a check off: `trivy:ignore`, `nosemgrep`,
`shellcheck disable=`, `zizmor: ignore` and `mobsf-ignore` have no effect, and
Trivy and Semgrep ignore files of the repository are not read. The one exception
on the settings side is a `.github/zizmor.yml` of the repository, which replaces
the shared zizmor settings; the report says so. A change is judged with the file
of its base, so adding or changing it counts only once it is merged.

| Input | Required | Meaning |
|---|---|---|
| `code-rules` | yes, unless `only` is set | `true` reads the code with Semgrep, for a private repository; `false` for a public one, which has CodeQL. Every caller must give it: there is no default, and the step fails without it |
| `exclude` | no | Files and folders that Semgrep, shellcheck and mobsfscan leave out, one per line. Every other check reads everything. The report names each one |
| `python-version` | when the repository has requirements files | Python version they are resolved for, such as `3.12` |
| `only` | no | `maven-packages`: resolve the Maven packages, upload their POM files, and do nothing else |
| `maven-packages` | when the repository has a `pom.xml` | `security-maven`, the artifact of the job that ran with `only` |
| `needs` | with `maven-packages` | `${{ toJSON(needs) }}` |
| `github-token` | no, default the job token | Reads the artifacts of the run, with `maven-packages`; the earlier runs of the workflows and their jobs, and on a push without an earlier pass a check suite. The scanners do not get it |
| `tfvars` | no | Tracked JSON file with Terraform variables that switch on resources that are off by default. A key that looks like a secret is refused |
| `dependency-review` | no | `${{ steps.<id>.outputs.vulnerable-changes }}` of `actions/dependency-review-action` run with `warn-only: true`. Public repositories |
| `dependency-review-expected` | no, default `false` | `true` turns a pull request red when that output is missing |

| Output | Meaning |
|---|---|
| `results` | Folder for the input `results` of `security-report` in the same job |
| `digest` | With `only`, the digest of the artifact `security-maven` |

The job runs on Linux x86_64 (`ubuntu-24.04`: the package list of mobsfscan is
for its Python) with git, python3 and docker, and needs a checkout with
`fetch-depth: 0`. Scanners are fixed releases, checked by checksum or image
digest; packages are installed by hash. The Semgrep rules and Trivy's
vulnerability database are fetched in every run.

A file that should have been examined and was not turns the verdict red: a
lockfile or manifest that declares packages and yields none, a manifest without
a lockfile, a Dockerfile or Terraform folder that Trivy did not read, a tracked
code file that Semgrep did not read (also one over its size limit of 1 MB, or of
a kind it has no rules for), a `pom.xml` without `maven-packages`, requirements
files without `python-version`, and a requirements file that says where packages
come from. Exclude what is not this repository's code.

The jobs of a private repository, together with `security-comment` below:

```yaml
  security:
    runs-on: ubuntu-24.04
    timeout-minutes: 20
    permissions:
      contents: read
      # Reads the earlier runs of this workflow: a push is judged from the last
      # one whose job security passed.
      actions: read
      checks: read
      pull-requests: read
    outputs:
      security-comment: ${{ steps.report.outputs.comment-digest }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - id: scan
        uses: shelterbelt/ci-workflows/security-scan@v1
        with:
          code-rules: true
      - id: report
        if: ${{ !cancelled() }}
        uses: shelterbelt/ci-workflows/security-report@v1
        with:
          results: ${{ steps.scan.outputs.results }}
```

### Maven projects

A `pom.xml` names plugins that run while Maven resolves, so the packages are
resolved in a job of their own, named `maven-packages`, that does nothing else:

```yaml
  maven-packages:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    permissions:
      contents: read
      # On a push, the POM files are resolved for where the job security judges it
      # from. checks: read is used only when no earlier push passed.
      actions: read
      checks: read
    outputs:
      security-maven: ${{ steps.resolve.outputs.digest }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-java@d1374f8ac74474200d16ef8ecee22c7ae7a51880 # v6.3.0
        with:
          distribution: temurin
          java-version: '17'
      - id: resolve
        uses: shelterbelt/ci-workflows/security-scan@v1
        with:
          only: maven-packages
```

The job `security` then has `needs: [maven-packages]` and
`if: ${{ !cancelled() }}`, gives `security-scan` the inputs
`maven-packages: security-maven` and `needs: ${{ toJSON(needs) }}`, and gives
`security-report` the same `needs`.

## security-report

Judges the results of the scans, GitGuardian's result for secrets and, in a
public repository, what CodeQL found, and ends with one line:
`security: passed` or `security: failed: ...`. It writes the run summary, and on
a pull request hands the text of the comment to `security-comment`.

**The scan and the verdict are one job, `security`.** Every job of a run can write
or replace an artifact, so a result that travels between jobs could be forged by a
job that runs code of the change. The results therefore stay on this job's disk.
**Add nothing else to this job**: no step that runs a command of the repository,
no cache, no right to write. Any of those would let a change alter its own
verdict.

**A file from another job** counts only with that job's digest. The job that makes
it uploads it with `actions/upload-artifact` and declares the step's
`artifact-digest` as a job output of the same name as the artifact. No other job
can write that output. The file is downloaded, its SHA-256 compared with the
digest, and only then unpacked. A missing or different digest is red. Two such
files exist: `security-maven` (read by `security-scan`) and `security-xcode` (the
input `artifacts`, which takes no other, and only the analyzer's findings from
it).

| Input | Required | Meaning |
|---|---|---|
| `results` | yes | The output `results` of `security-scan` |
| `artifacts` | no | Result files of other jobs: `security-xcode`, or `security-xcode:build` when the job may be skipped because `changes` wrote `false` to its output `build` |
| `needs` | when the job has `needs` or `artifacts` is given | `${{ toJSON(needs) }}` |
| `accept-file` | no, default `.github/security-accept.json` | The accept list |
| `baseline-file` | no, default `.github/security-baseline.json` | The baseline |
| `codeql-languages` | no | Space-separated CodeQL languages of a public repository. Empty for a private one |
| `github-token` | no, default the job token | Reads the repository, pull requests, check runs, artifacts and code scanning results |

| Output | Meaning |
|---|---|
| `comment-digest` | On a pull request, the digest of the text of the comment. Declare it as the job output `security-comment` |

Permissions: `contents: read`, `actions: read`, `checks: read`,
`pull-requests: read`; `security-events: read` with `codeql-languages`. The same
in `security.yml`, whose weekly run reads the push runs. The GitGuardian app must be installed on the repository: its check is how secrets are
judged. The newest result of a commit counts, and only `success` passes.

### How a push is judged

A red push must not be forgotten by the next one. So a push is not judged over its
own commits only, but from the newest commit in its history for which the job
`security` passed in a push run of the same workflow on the default branch: the
commits since then are asked about their pull requests, and code, dependency and
settings findings are new when that commit does not have them. A manual or weekly
run, a pull request run, another branch and another workflow do not count.

This needs:

- `actions: read` and `checks: read` on the job, and on `maven-packages` where
  there is one. Without `actions: read` every push is red; `checks: read` is used
  only when nothing passed.
- The job named `security`, without a `name:`, because it is found by its id.

A push that fails for any reason does not become a start. The next one passes all
the same when what was wrong is gone and every commit since the start came through
a pull request that GitGuardian passed.

**Running a push run again.** When no other run has a pass, an earlier attempt of
the same run counts: the commit is the same and the job passed it then. What
GitGuardian says of the commit now still decides about secrets. Earlier attempts
of other runs never count.

**When nothing passed.** A new repository has no earlier pass, and neither has a
renamed workflow file, or a repository whose runs GitHub has deleted. The push is
then red and passes only with GitGuardian's own result for the pushed commit, as
[below](#a-push-without-a-pull-request). That result has to cover every commit
that the oldest push run of the workflow which GitHub still has brought in, and
all after it; when the commit before this push is older still, everything after
that one. When the oldest push created the branch or replaced the history, that
is everything after the first commit. **The first
commit of a history cannot be put into a pull request, so it is not checked**; the
report says so, and only GitGuardian's own monitoring sees it. When the workflow
gets the job `security` for the first time, the same rule applies to the runs it
had before.

**What GitHub deletes is forgotten.** It deletes runs, red ones too, after the
retention period of the repository (Settings, Actions, General; 90 days unless
changed; a private repository allows up to 400). So:

- A repository without a push run for that long has no pass left.
- A red push whose run is deleted is no longer known. The next push is judged from
  the commit before it, which is the red one, and a temporary pull request for the
  newer commits turns it green without asking about the red ones. Deal with a red
  push before its run is deleted.

The weekly run of `security.yml`, and a manual run, warn in their summary when the
newest push run did not pass the job `security`, when the newest pass is more than
45 days old, or when no run with the job is listed. It is a warning in a run that
may be green, so read it. GitHub switches off the scheduled workflows of a public
repository after 60 days without activity; the warning then stops too.

**What the job cannot get past.**

- When the commit compared with cannot be scanned (a dependency that can no longer
  be resolved, a scanner that fails on the old code), a push names it as a warning
  and counts every finding that was not read there as new. Accept them through the
  accept list if they are old. On a pull request it is an error, as before.
- A baseline entry is proven on a push against the start, which can be older than
  the base of the pull request that added it. So a finding that arrived with a red
  push cannot be taken into the baseline: the pull request is green, and the push
  is red with "without proof". Take the entry out again and use the accept list.
- After more than 300 earlier runs of the job without a pass, or more than 1000
  push runs, the start cannot be told and the push is red until GitHub has deleted
  older runs.

**What turns the verdict red:**

- a new finding of severity critical, high or unknown (others are listed only)
- an accept entry that has expired while its finding is still there
- an accept list or baseline that is missing, unreadable or wrong
- a baseline entry that is added without proof
- a scan that failed, or a file that was not examined
- a job that `security` needs did not succeed
- no success from GitGuardian, for a push for any commit since the job last
  passed

On a pull request and on a push, a finding of Trivy, Semgrep, the own rules,
shellcheck, zizmor or mobsfscan is new when the commit compared with does not have
it. A finding of the Xcode analyzer is new when the baseline does not have it, and
a finding of CodeQL when neither the baseline nor, on a pull request, the base
branch has it. On a weekly or manual run everything is judged against the
baseline.

**Two files in each repository.** The accept list holds what the owner accepted,
each with a reason and a date:

```json
{"schema": 1, "accepted": [
  {"id": "CVE-0000-00000", "path": "package-lock.json", "package": "example",
   "reason": "The function is not used", "expires": "2027-03-31"}
]}
```

`id`, `path`, `reason` and `expires` are required; `package` and `also` (a list of
further ids) are optional. The baseline holds the findings that were there when
scanning began:

```json
{"schema": 1, "created": "2027-01-01", "findings": {}, "codeql": []}
```

For the first baseline, start `ci.yml` by hand, download the artifact
`baseline-candidate` of that run, read each finding, and commit it through a pull
request. CodeQL findings appear in it as alert numbers only.

A run started by hand asks no GitGuardian and judges against the baseline of its
own branch. Off the default branch it is therefore always red, so that it cannot
stand in for the check of a pull request; it still uploads `baseline-candidate`.

A repository that scans also has `.github/workflows/security.yml`, which runs
the same jobs once a week and by hand, without `security-comment` and without a `ci-ok`.

**A public repository** also has CodeQL, set up in the workflow (CodeQL's default
setup stays off), and dependency review:

```yaml
  codeql:
    runs-on: ubuntu-24.04
    timeout-minutes: 20
    permissions:
      contents: read
      security-events: write
    strategy:
      fail-fast: false
      matrix:
        language: [javascript-typescript, actions]
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: github/codeql-action/init@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        with:
          languages: ${{ matrix.language }}
          build-mode: none
          trap-caching: false
          dependency-caching: false
        env:
          CODEQL_OVERLAY_DATABASE_MODE: none
      - uses: github/codeql-action/analyze@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
        with:
          category: /language:${{ matrix.language }}

  security:
    needs: [codeql]
    if: ${{ !cancelled() }}
    runs-on: ubuntu-24.04
    timeout-minutes: 20
    permissions:
      contents: read
      checks: read
      pull-requests: read
      security-events: read
    outputs:
      security-comment: ${{ steps.report.outputs.comment-digest }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - id: review
        if: github.event_name == 'pull_request'
        uses: actions/dependency-review-action@bbc44d14a204704ccc493733616cd1e93a0321ec # v5.0.1
        with:
          warn-only: true
          fail-on-severity: low
          fail-on-scopes: runtime, development, unknown
          license-check: false
      - id: scan
        if: ${{ !cancelled() }}
        uses: shelterbelt/ci-workflows/security-scan@v1
        with:
          code-rules: false
          dependency-review: ${{ steps.review.outputs.vulnerable-changes }}
          dependency-review-expected: true
      - id: report
        if: ${{ !cancelled() }}
        uses: shelterbelt/ci-workflows/security-report@v1
        with:
          results: ${{ steps.scan.outputs.results }}
          needs: ${{ toJSON(needs) }}
          codeql-languages: javascript-typescript actions
```

### Existing CodeQL findings

GitHub shows code scanning results only to people with write access, but the
report of a public repository is for anyone. A CodeQL finding is therefore
described with rule, file and line only when the run can tell that it is new.
Every other one, existing or accepted, appears as a count and its alert number in
the comment, the run summary and the log. Look the number up under Security, Code
scanning.

That stops short of hiding them in these cases:

- A change that edits a flagged line, or the lines right after it, gives the
  finding a new fingerprint. It then counts as new and is named, here and by
  GitHub's own check.
- A finding that a weekly, manual or push run reports for the first time, and that
  neither the baseline nor the accept list holds, counts as new and is named. A newer CodeQL query can
  cause that for old code.
- An accept entry for a CodeQL finding puts its rule and path into the accept
  list, which is a public file in a public repository.
- GitHub's own check `CodeQL` annotates the alerts that it takes to be new with
  file, line and rule, for anyone to read.
- **Do not re-run a public repository's run with debug logging.** The CodeQL
  action then uploads its databases, logs and results as artifacts, which any
  signed-in user can download.

## security-comment

Writes the report as one pull request comment and updates it in place, only while
the commit of the run is still the head of the pull request. It is a job of its
own because it needs the right to write. It needs no checkout, takes the text only
with the digest that `security` handed over, and never fails a run: what goes
wrong is a warning.

| Input | Required | Meaning |
|---|---|---|
| `needs` | yes | `${{ toJSON(needs) }}` |
| `github-token` | no, default the job token | Reads the artifacts of the run and writes the comment |

Permissions: `actions: read`, `pull-requests: write`.

```yaml
  security-comment:
    needs: [security]
    if: ${{ !cancelled() }}
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      actions: read
      pull-requests: write
    steps:
      - uses: shelterbelt/ci-workflows/security-comment@v1
        with:
          needs: ${{ toJSON(needs) }}

  ci-ok:
    needs: [build, security, security-comment]
    if: always()
    # ... calls gate, as above
```

## xcode-analyze

Runs Xcode's static analyzer on one scheme without signing and adds what it found
to the result file `xcode-analyzer.json`. It is for Objective-C and C: it does not
cover Swift, and the report says how many Swift files that leaves out. Call it
once per scheme with the same `output` folder, and the calls add up to one count.

| Input | Required | Meaning |
|---|---|---|
| `kind` | yes | `project` or `workspace` |
| `path` | yes | Path of the `.xcodeproj` or `.xcworkspace` |
| `scheme` | yes | Scheme name |
| `destination` | no, default `generic/platform=iOS Simulator` | `xcodebuild` destination |
| `exclude` | no | Paths that are not this repository's code, one per line, such as `Pods/`. One given to any call holds for the whole result |
| `output` | yes | Folder for the result file |

A tracked `.m`, `.mm` or `.c` file that no call analyzed turns the verdict red: add
its target to the scheme's Analyze action, or exclude it. Findings of the
`core.`, `unix.`, `osx.`, `security.` and `cplusplus.` checkers (localization
checks apart), a null passed to a `nonnull` parameter and a null returned from a
`nonnull` method are high. The rest are medium and only listed.

The analyzer builds the project, so it runs on macOS in the job with the other
Xcode steps. Permissions: `contents: read`. The result goes to `security` as a
file of another job:

```yaml
  xcode:
    runs-on: xcode-27
    timeout-minutes: 30
    permissions:
      contents: read
    outputs:
      security-xcode: ${{ steps.analysis.outputs.artifact-digest }}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      # First, and uploaded before anything runs the tests of the change.
      - uses: shelterbelt/ci-workflows/xcode-analyze@v1
        with:
          kind: project
          path: App/App.xcodeproj
          scheme: App
          output: ${{ runner.temp }}/analysis
      - id: analysis
        if: ${{ !cancelled() }}
        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          name: security-xcode
          path: ${{ runner.temp }}/analysis
          if-no-files-found: error
          overwrite: true
          retention-days: 1
```

The job `security` then has `needs: [xcode]`, `if: ${{ !cancelled() }}` and
`actions: read`, and gives `security-report` the inputs
`artifacts: security-xcode` and `needs: ${{ toJSON(needs) }}`.

## Renovate presets

Three files in `renovate/` hold the rules for dependency updates. Renovate reads
them; no action uses them. A private repository runs the bot.

| Preset | Listed by | What it does |
|---|---|---|
| `base` | every repository with Renovate | Updates on Mondays, once a version is 7 days old. Patches, and minors from 1.0 up, share one pull request. At most four other and four security pull requests are open. Merges nothing by itself |
| `safe` | a repository that merges its own updates | Patches, and minors from 1.0 up, merge themselves after a green check on top of the current base |
| `held` | every repository with Renovate | Keeps these for the owner, each on its own branch: majors, minors of `0.x` packages, GitHub Actions, Terraform providers, database images and packages, and minors of Python and Go |

A repository refers to them in its `renovate.json`, at the `v1` tag:

```json
{
  "extends": [
    "github>shelterbelt/ci-workflows//renovate/base#v1",
    "github>shelterbelt/ci-workflows//renovate/safe#v1",
    "github>shelterbelt/ci-workflows//renovate/held#v1"
  ]
}
```

- **Keep this order: `base`, `safe`, `held`.** A later rule wins, so `held` has
  the last word over `safe`.
- A repository that does not list `safe` merges nothing by itself.
- A repository's own rules come after all three and win over them. A rule there
  that turns merging on can undo `held`.
- A security fix does not wait 7 days. `held` applies to it like to any update.
- `v1` moves for a preset under the same rules as for an action. Until then, try
  a change by referring to its full commit hash in place of `v1`.

`tests/test-renovate-presets.sh` fails when a change to a preset would let a held
update merge itself. A preset that is changed on purpose needs the same change in
the test.

## When the check is red

The one check that decides is `ci-ok`: public repositories require it for a
merge, and in private ones it is the rule to wait for it. GitHub's own check
`CodeQL` (code scanning results) can be red as well and is not required.

Open the run. The summary of the job `security`, and on a pull request the
comment, start with the reasons.

**A new finding.** Fix it, or accept it:

1. Copy the line that the report prints for it into the list `accepted` of
   `.github/security-accept.json`. The line ends in a comma; leave that off the
   last entry of the list.
2. Fill in `reason`. An empty reason is refused.
3. Keep or change `expires`, which is 90 days ahead. Dates are UTC. From the day
   after it, the check is red again if the finding is still there.

The entry can go into the same pull request that brings the finding in. The
summary and the comment then list it under **Accept list changed**, so read that
part before you merge. In a public repository the file is public. A CodeQL finding
that is shown as a number only gets no line to copy: take rule and path from its
alert under Security, Code scanning.

**An acceptance has expired.** Decide again: fix the finding, or give the entry a
new date.

**Baseline changed.** The baseline holds findings from before scanning began. A
new entry counts only when the finding is already there on the other side of the
comparison; otherwise the check is red. Use the accept list for anything new.
**A baseline is never renewed to make a run green.**

**A secret.** Revoke it first, where it was issued. Then close the incident in the
GitGuardian dashboard (resolved or ignored), and have the commit scanned again
through a temporary pull request, as under
[A push without a pull request](#a-push-without-a-pull-request). For a red pull
request, `START` is its base branch and `SHA` its head commit, and the run to
re-run is the one of that pull request. **Do not use "Re-run" on GitGuardian's
check:** an old check cannot be re-run, and it ends as `neutral`, which does not
pass. Git history is not rewritten. A secret that GitHub refused at the push never
got there; GitHub refuses them in public repositories only.

**"pushed without a pull request, so not checked for secrets".** See
[A push without a pull request](#a-push-without-a-pull-request).

**A weekly run is red.** Something new became known about code that is already
merged. Fix it or accept it through a pull request.

**"could not read all of .github/workflows/... ".** With `code-rules: true`,
Semgrep cannot parse an unquoted or double-quoted `${{ }}` in a `run:` line, and
what it could not read is red although it may hold nothing. Pass the value through
`env:` and use the variable in the script.

**The result of `security-xcode` is missing**, or a scanner could not be
downloaded. A `xcode-27` runner is not always there, and a download can fail:
`gh run rerun <run> --failed`. The analyzer's result and the POM files of
`maven-packages` are kept for one day; after that re-run the whole run.

## A push without a pull request

GitGuardian gives a result for pull requests, not for commits pushed straight to a
branch. Such a push is red with "pushed without a pull request, so not checked for
secrets", also when it is harmless, after some five minutes of waiting. **So is
every later push**, until the commit is dealt with: each is judged from the last
pass ([How a push is judged](#how-a-push-is-judged)). A push passes only when
GitGuardian has passed the pushed commit itself for all commits since then, or
each of them came through a merged pull request that it passed. Changes through a
pull request have no extra step.

To get a result, put the same commits through a temporary pull request, let
GitGuardian check it, close it **without merging**, and re-run the failed jobs.
Take the newest red run: one result covers every commit since the start, and the
older runs stay red in the list. In a clone of the repository:

```bash
R=shelterbelt/<repository>
RUN=<id of the newest red run>   # the number in its address
SHA=$(gh api "repos/$R/actions/runs/$RUN" --jq .head_sha)

# Where the commits that are judged start. The report names it too. Only the line
# that the job writes itself is taken, not the same words in a file name or in a
# message of a scanner.
START=$(gh run view "$RUN" -R "$R" --log | awk -F '\t' '$1 == "security" { print $3 }' |
  sed -n 's/^[^ ]* security-scan: this push is judged from \([0-9a-f]\{40\}\)$/\1/p' | head -n 1)

# Two temporary branches: where the judged commits start and where they end.
git fetch origin
git push origin "$START:refs/heads/scan/base" "$SHA:refs/heads/scan/head"
gh pr create -R "$R" --base scan/base --head scan/head \
  --title "Secret check of a direct push" --body "Temporary. Do not merge."

# Repeat until the newest one says "completed success".
gh api "repos/$R/commits/$SHA/check-runs?app_id=46505&filter=all" \
  --jq '.check_runs | sort_by(.id) | last | "\(.status) \(.conclusion)"'

gh pr close -R "$R" scan/head
git push origin --delete scan/head scan/base
gh run rerun "$RUN" --failed -R "$R"
```

In a repository with a job `maven-packages`, run the whole run again (leave out
`--failed`): the POM files of the first attempt are kept for one day only.

- If GitGuardian reports a secret, the check stays red: revoke the secret first,
  close the incident, and go through these steps again.
- The temporary pull request also starts the repository's pull request workflows.
  Cancel them to save minutes: `gh run list -R "$R" --branch scan/head`, then
  `gh run cancel <id>`.
- If `START` is `SHA` itself (the run passed in an earlier attempt), take the line
  of the first attempt: add `--attempt 1` to `gh run view`. If that says the same,
  take `START=$(git rev-parse "$SHA^")`.
- If `START` comes out empty, the job could not tell where to judge from, and the
  report says why. Put that right first: for a passing fault of GitHub, run the
  failed jobs again; a missing `actions: read` needs a change to the workflow, and
  the run of that push is then the one to take.
- A push that created the branch or rewrote it (a force-push) stays red. The next
  push is judged from the last pass that is still in the history, so what a
  rewrite brought in is asked about again. When no pass is left in the history, it
  is judged as under [How a push is judged](#how-a-push-is-judged), without the
  first commit.

## What is not covered

**No scanner for the code:**

- Objective-C has no CodeQL and no Semgrep. It gets Xcode's analyzer, where the
  repository calls `xcode-analyze`, and mobsfscan's patterns.
- Swift is checked for patterns only (mobsfscan, and in a private repository
  Semgrep).
- zsh and Lua are not checked.
- Nor are shell fragments without `.sh` or an `sh`/`bash` first line, `*.bats`
  files, and templates that are not Compose files.
- Other files (binaries, fonts, styles and markup, Apple project files, settings
  files) are not checked. Semgrep's rules may read some of them in a private
  repository; they are not counted as examined.

**Limits of the checks that exist:**

- The rule for open SSH ports reads written values only: it does not follow
  variables. A value in a Compose template that a variable fills in is not judged.
- Vendored libraries without a manifest are not checked for known vulnerabilities.
- Test-scope dependencies of a `pom.xml` are not read by Trivy.
- Python requirements are read from files named `requirements*.txt`, or any
  `.txt` file in a folder named `requirements`. Under another name they are
  neither read nor reported.
- Medium and low findings are listed and never turn the check red.
- The weekly run covers code, dependencies and settings, not secrets. Those are
  caught at the push (public repositories), on pull requests, on pushes without
  one, and by the GitGuardian app, which watches every push and reports to its
  dashboard.
- The first commit of a history is not checked for secrets by the job: it cannot
  be put into a pull request.
- A red push is known only as long as GitHub keeps its run.
- The jobs `maven-packages` and `security` each take the start. If another push
  run passes between them, the two differ, and findings of the commit compared
  with may count as new.

**What the change itself can still influence.** Read such changes with care:

- The Xcode analyzer's result comes from the job that builds the change, so build
  scripts of the change could falsify it. The owner accepted this. The report says
  so and names the changed files that run during the build. The analyzer also
  leaves out what the code hides from it, such as a part under
  `#ifndef __clang_analyzer__`.
- A change that edits the workflow, or a `pom.xml` whose plugins run while Maven
  resolves, can switch off its own check. A direct push that does this can also
  pass, and the next push is then judged from there.
- A change to the accept list or to `exclude` in the workflow changes what is
  judged. Both are visible in the diff.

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

This repository scans itself. `ci.yml` has the jobs `codeql`, `security` and
`security-comment`, and `security.yml` repeats the scans weekly. They name the
actions by path, so a change is judged by its own version of them. The self-test
in `smoke` and the owner's review guard that: `smoke` runs the real scanners on
planted findings and fails when one is missed. A change to the comment script
runs with the right to write comments, which is accepted because only the owner
can push here and the token of a fork can only read. The packages of mobsfscan,
in `security-scan/requirements/mobsfscan.txt`, are part of the dependency scan.
`tests/test-security-rules.sh` needs docker.

This repo shows no coverage figure, because it holds shell scripts and workflow
actions, not application code.

### New versions of the scanners

Renovate watches what is pinned here, with the settings in `renovate.json`: the
scanner images, uv, Trivy, octocov, ShellCheck, actionlint, the GitHub Actions
and mobsfscan. A new version of a scanner arrives as a pull request of its own.
Nothing merges itself: the owner merges it. It reaches the project repositories
only when `v1` moves, by the rule under
[Referencing these actions](#referencing-these-actions).

- uv, Trivy and octocov arrive with their new checksum, written into the same
  pull request from the table `.github/renovate-checksums.json`. A new download
  with a checksum needs an entry there. **Do not merge while the status
  `renovate/artifacts` is red:** the checksum or the list of packages was not
  renewed.
- The registry of zizmor gives no release date, so the bot does not wait 7 days
  for it. Look at the date of the release before you merge.
- The list of mobsfscan's packages is made from
  `security-scan/requirements/mobsfscan.in`. The bot renews it by running the
  command in its head again. Renew it by hand with the same command, run from the
  root of the repository: with another option, such as `--python-platform`, the
  bot can no longer read it.
- **Accepted advisories:** `.github/security-accept.json` accepts advisories in
  `pyjwt` and `mcp` because no release of mobsfscan allows the fixed versions.
  Look at this on every update of mobsfscan: when it allows fixed versions, remove
  their entries. A pull request of the bot for `pyjwt` or `mcp` alone cannot be
  built until then.
