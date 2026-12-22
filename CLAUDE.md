# secretsR — context for a new session

Credential resolution for Studyflix R applications. One exported function,
`secret_get()`, backed by Secret Manager (`gsm`) or, for tests and break-glass,
environment variables (`env`). This is **Plan C1** of the Google Secret Manager
migration. The `file` backend was removed in 0.3.0 (Plan F): `SF_SECRET_BACKEND`
unset now means `gsm`, `file` stops with a message naming the removal, and
`secret_get()`'s `file_key` argument stays one release only, refusing any value
other than `NULL`.

## Read these first

The design lives in the infrastructure repo, not here:

- `Shiny-0-studyflix-infrastructure/docs/superpowers/specs/2026-08-07-google-secret-manager-design.md`
  — §5.1–5.4, §5.10, §5.13 are what this package implements. **Read §5.3 before
  touching authentication.**
- `.../specs/2026-08-10-gsm-iam-matrix.md` — which principal gets which secret.
- `.../specs/2026-08-14-gsm-key-custody.md` — service-account key rules.
- `.../plans/2026-08-17-secretsr-package.md` — the plan this was built from,
  with a revision history of what two earlier versions got wrong.

## Environment (verified 2026-08-18, Windows dev machine)

- **`Rscript` is not on `PATH`.** Use
  `%LOCALAPPDATA%Programs\R\R-4.6.1\bin\Rscript.exe`.
- **Rtools is not installed.** `devtools::check()` aborts without it even for a
  pure-R package. Bypass with `options(buildtools.check = function(action) TRUE)`.
- Invoke R from **PowerShell**; use **Git Bash** for git/gcloud.
- Keep every `Rscript -e` string on **one line** — a multi-line one segfaults
  here (exit 139).
- gargle 1.6.1, httr2 1.2.3, testthat 3.3.2, roxygen2 8.0.0.

```powershell
$R = "$env:LOCALAPPDATA\Programs\R\R-4.6.1\bin\Rscript.exe"
& $R -e "devtools::test()"
& $R -e "options(buildtools.check=function(a) TRUE); devtools::check(args='--no-manual', error_on='warning')"
```

Baseline: **171 expectations in 82 tests, 5 skipped, check 0 errors /
0 warnings** (v0.3.3, 2026-12-22, Windows). Three of the five skips are
Windows-only: the empty-string tests, which run on the Linux CI runner. v0.3.2
measured 164 expectations in 80 tests (2026-12-21); v0.3.1 measured 149 in 73
(2026-12-18); v0.3.0 measured 103 in 61,
2 skipped (2026-11-06); v0.2.0 measured 125 in 79, the difference being the file
backend's tests. The check's notes on Windows are environmental: CRAN incoming
("New submission") and no pandoc for README.md, and in a git worktree the hidden
`.git` file.
Integration tests run only with `SECRETSR_INTEGRATION=1` and need GCP access to
`studyflix-secrets`. Run them alone, `devtools::test(filter = "integration-gsm")`
under `SF_SECRET_BACKEND=gsm`, so no unit test reaches Secret Manager with a real
login. Measured on v0.3.2 (2026-12-21, Windows laptop, gcloud ADC): 2 tests,
3 expectations, 0 failures, as on v0.3.1 the same day.

**Keep this number current.** It was left at 66 through two commits that added 51
tests, and a review then cited the stale figure to call a correct expectation
unmeetable. A test count that lies is worse than no test count.

## The discipline that matters here

**Three separate rounds of this package's design shipped a guard that could not
fail.** Each time the tests were green and the constraint was violated:

1. `token_fetch(cred_funs = ...)` — an argument that does not exist, so the
   credential chain was never pruned. The tests asserted on arguments passed to
   our own wrapper, so they passed.
2. A token cache added later meant the pruning tests got cache hits and their
   mocks never fired — two errored, one passed vacuously.
3. The restoration test read its baseline *after* an earlier test had already
   mutated the registry, so a session-global `cred_funs_set()` compared pruned to
   pruned and passed.

**So: after changing anything in `R/backend_gsm.R`, deliberately break it and
confirm the tests fail.** Reading is not sufficient — all three survived careful
review and died in seconds under mutation.

Known-good mutations, with expected results, all in
`test-backend_gsm-token.R`. A test that expects one error message and gets
another *errors* rather than fails (testthat 3e re-raises it), so the network
tests show up as failing tests with 0 failed expectations:

| Mutation | Failed expectations | Failing tests |
|---|---|---|
| `local_cred_funs(...)` → `cred_funs_set(...)` | 4 | 2 |
| delete the `local_cred_funs` line | 2 | 7 |
| `secretsR_record_network_failure()` returns `fun` unwrapped | 0 | 6 |
| the calling handler records nothing | 0 | 6 |
| `secretsR_token()` stops without `failures$network` | 0 | 6 |
| one `failures` environment shared across fetches | 0 | 4 |
| the kind taken from `conditionMessage(cond)` | 2 | 4 |
| `credentials_gce` left unwrapped | 0 | 1 |
| the handler on `error` instead of `curl_error` | 0 | 2 |

Measured 2026-12-21 on v0.3.2, each in a fresh process on a copy of the package.

**Run each mutation in a fresh R process.** The `cred_funs_set` mutation leaks
the pruned registry into its process, and the next mutation run in the same
process then shows 0 failures instead of 2 (seen 2026-12-18).

## Invariants that must not regress

- **The credential chain is pruned to `{app_default, gce}` for the duration of
  each call, and restored after.** gargle's default chain ends with
  `credentials_user_oauth2`, which opens a browser — in an unattended FlowForce
  job that *hangs instead of crashing*. Use `local_cred_funs()`, never
  `cred_funs_set()`, or `bigrquery`/`googlesheets4` in the same process lose
  their auth chain permanently.
- **Every token request is bounded and quiet, and a refresh that only warns has
  failed.** The first fetch and every refresh run under
  `secretsR_httr_config()` (15 s timeout, httr verbose off, since
  `httr::with_config()` adds to a global `httr::verbose()` rather than replacing
  it) with gargle's verbosity pinned to `info`. When Google rejects an
  authorized_user refresh, httr only warns and keeps the old access token, so
  the refresh handler treats a warning as a failure. A token without an access
  token is never cached. All four were found by the 2026-12-18 review (0.3.1).
- **A network failure during the token fetch is named as one** (0.3.2).
  `gargle::token_fetch()` turns every error of a credential function into `NULL`,
  so each registered function is wrapped by `secretsR_record_network_failure()`:
  a calling handler records the kind of a `curl_error` from its **class**, never
  its message (for a damaged key file that can quote the private key), and lets
  the error continue. The record is new for every fetch, and an error a credential
  function catches itself (`is_gce()` off GCE) never reaches it. That last part is
  R's guarantee (the inner exiting handler is found first), so no test asserts it:
  the PR's first version had one, and the review showed it could not fail. The
  wrappers keep gargle's names, so the registry tests are unchanged. The two
  end-to-end tests run the real gargle, httr and curl against a proxy on a closed
  local port, with fake credentials.
- **No path returns `NA`, `NULL` or `""`.** Enforced centrally in
  `secretsR_validate()`. The defect this guards is real: a `"google sheets"` typo,
  or version skew between the installed and expected Billomatics, makes
  `authentication_process()` return bare `NA` with no error at all.
- **No credential value reaches any message, warning, error or console output.**
  The check is in the plan's Task 7 Step 6 — it greps for payload-bearing
  variables interpolated into `stop`/`warning`/`message`, not for the words
  themselves.
- **`SF_GSM_PROJECT` is honoured only outside production.** This is defence
  against **misconfiguration** — a stray `SF_GSM_PROJECT` in a profile or an
  inherited environment, and `.Renviron` is the actual cutover mechanism, so
  that is a live risk rather than a hypothetical one.
  **It is not defence against an actor who controls a job's environment**, and
  an earlier version of this line claimed it was. Two reasons it is not: in
  production the project comes from the file named by
  `GOOGLE_APPLICATION_CREDENTIALS`, an environment variable of the same
  writability; and on the FlowForce host a job's environment *is* its command
  string (`env VAR=… Rscript …`), so that actor already runs arbitrary code.
  Keep the rule, drop the claim — see `R/backend_config.R` and
  `PubPackR/secretsR#2`.
- **The cache key must contain everything that changes what a name resolves
  to**: backend, project, name and version. Until 0.3.0 it also held a hash of
  `file_key` and, for the `file` backend, `getwd()`; both went with that
  backend. `getwd()` stays out deliberately — for `gsm`/`env` it would turn a
  directory change into an API call, and a test pins that. Since 0.3.1 only
  `gsm` is cached: `env` reads its variable on every call, so a changed or unset
  variable is seen.
- **`secret_get()` is the primary export.** Two others: `secret_cache_clear()`,
  so a laptop R session can pick up a rotated secret without restarting R (a
  Shiny app restarts instead, see the TTL item below), and `secret_backend()`
  (v0.2.0), so a consumer can branch on the backend without reaching into `:::`
  or re-implementing the resolution rules. `secret_backend()` is a *report*, not
  a permission — `secret_get()` still enforces the production guard, so knowing
  the backend cannot be used to bypass it. Keep the export list this short.
- **There are TWO legacy data keys**, `studyflix-legacy-data-key-billomat` and
  `-asana`, both Secret Manager secrets. Established 2026-08-20 by sweeping every
  `encrypt_object()`/`decrypt_object()` call site org-wide: ~49 pass
  `keys$billomat[1]`, 9 pass `keys$asana[1]`. Under design §3.3 those are
  different strings, so a single data key would leave `base-02`'s output
  unreadable.

## Outstanding — not yet done

Two independent reviews found more than has been fixed.

**Test-coverage gaps** — four of five closed in `f20bdd7`, the fifth in 0.3.1:

- ~~No test for the `httr2_http_401` handler.~~ Closed: asserts the message and
  that `.token` **and** `.token_minted_at` are `NULL` afterwards.
- ~~`req_timeout()` and `req_retry()` are unasserted.~~ Closed: the request is
  captured and `retry_max_tries`, `retry_on_failure`, `retry_is_transient` and
  `timeout_ms` are all asserted. Note this pins *configuration*, not behaviour —
  httr2's mock seam short-circuits `req_perform()` before the retry loop, so
  retrying cannot be observed by performing. Verified on httr2 1.2.3 and 1.3.0.
- ~~The §5.2-mandated WARN is unasserted.~~ Closed, including the once-per-process
  throttle. It is captured from **stdout**: log4r's default console appender
  writes there. Without log4r installed, `secretsR_warn()` degrades to
  `warning()`, which goes to stderr — the two paths do not agree on a stream.
- ~~`secret_get_file()`'s default `file_key` is never exercised.~~ Closed, and
  moot since 0.3.0 removed the function.
- ~~Three empty-string tests are vacuous on Windows.~~ Closed in 0.3.1:
  `withr::with_envvar(c(X = ""))` *unsets* the variable on Windows, so they took
  the unset path there. They are now skipped on Windows with a note, and each
  first asserts that the variable is set and empty, so on the Linux CI runner
  they cannot pass by taking the unset path either.

**From the 2026-12-18 review** — 0.3.1 fixed all but one, 0.3.2 the last:

- ~~A network failure during the token fetch is reported as a rejected key or a
  missing login.~~ Closed in 0.3.2, see the invariant above. Ticket:
  https://app.asana.com/0/0/1221656190033209/f
- ~~Found while fixing it: a laptop ADC (`type: authorized_user`) passed through
  `GOOGLE_APPLICATION_CREDENTIALS` is reported as "the service-account key ...
  was rejected by Google" when its fetch fails for a reason other than the
  network.~~ Closed in 0.3.3: `secretsR_no_credentials_message()` gives such a
  file the login advice, and only a service-account key the key and clock
  advice. Ticket: https://app.asana.com/0/0/1221748221748869/f

**Design items deferred:**

- ~~**No TTL on cached secret values.** A Shiny process serves a rotated secret
  indefinitely, and the failure then surfaces at the DB/API connect, far from the
  cause. `secret_cache_clear()` exists but nothing calls it and no Shiny recipe
  ships.~~ Decided 2026-12-22, closed without code: no expiry. The Shiny
  container is restarted after every rotation, as the rotation runbook says
  (`Shiny-0-studyflix-infrastructure/docs/credential-rotation.md`, "Shiny
  dashboards — NOT automatic"), and the README sends a Shiny app there. An
  expiry was rejected: it would not rebuild a database pool opened with the old
  value, and it adds a failure when Secret Manager is unreachable. Ticket:
  https://app.asana.com/0/0/1221751498751259/f
- ~~A plaintext value lives in the cache environment for the process lifetime, so
  `options(error = dump.frames)` in a FlowForce job would serialise it into
  `last.dump.rda`.~~ Wrong as stated, corrected in 0.3.3 (README, "Secrets in an
  R dump"). Checked 2026-12-22 against `dump.frames()`'s source and with a probe
  of fake values: the cache is never written, because the frames reach it only
  through the namespace, which R serialises by name. What a dump does hold is
  every secret in a stack frame's locals, and with `include.GlobalEnv = TRUE` the
  global environment. It reaches disk with `to.file = TRUE`, or without it when
  the workspace is saved, because the dump then sits in the global environment
  as `last.dump` (review of #8, 2026-12-22). `Rscript` implies `--no-save`, so a
  job writes neither.

## Server findings — kept out of this repository

Everything measured on the production host — what is installed there, what the
working directories are, what egress works, what the `keys/` layout looks like,
and which defences are not yet in place — lives in the **private** infrastructure
repository at `docs/gsm-server-findings.md`, not here.

That is deliberate. This package is public. Those notes name the host and
describe how credentials can be harvested from a running job, and that remains
true until cutover — while public git history is permanent. The package source
is safe to publish; the operational reconnaissance is not.

Read `Shiny-0-studyflix-infrastructure/docs/gsm-server-findings.md` before doing
anything that touches the server, and record new measurements there rather than
in this file.

## House rules

`~/.claude/CLAUDE.md` governs. Two clarifications for this repo:

- The `do/` / `func/` folder standard applies to *applications*. This is an R
  package modelled on `PubPackR/dbconnectorR`, so `R/`, `man/`, `tests/` are
  correct.
- The `<<-` ban is flat and package code uses none. Test helpers use `<<-` into
  the `test_that` frame, which is idiomatic testthat and outside the rule's reach.

Every function carries roxygen with `@param`/`@return` and a `# ---- start ---- #`
marker; internals are `@noRd`.
