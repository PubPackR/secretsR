# secretsR

Credential resolution for Studyflix R applications. One function, two
backends.

```r
secret_get("studyflix-billomat-api-key")
```

Part of the Google Secret Manager migration — see
`Shiny-0-studyflix-infrastructure/docs/superpowers/specs/2026-08-07-google-secret-manager-design.md`
(Plan C1).

## Backends

Chosen per process by `SF_SECRET_BACKEND`. **Never set it machine-wide.**

| Value | Source | When |
|---|---|---|
| `gsm` | Google Secret Manager | Production, laptops, everything real. |
| `env` | `SF_SECRET_<NAME>` | Unit tests and break-glass. **Not a deployment mechanism.** |

Unset means `gsm`. There are no `.env` files anywhere in this design.

`env` maps a name by upper-casing it and turning hyphens into underscores, so
`studyflix-x`, `studyflix_x` and `STUDYFLIX-X` all read `SF_SECRET_STUDYFLIX_X`.
The name `backend` is refused, because it would read the switch
`SF_SECRET_BACKEND` itself. `env` reads the variable on every call and caches
nothing, so a test that changes or unsets it sees the change.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `SF_SECRET_BACKEND` | `gsm` | Which backend to use |
| `SF_GSM_PROJECT` | `studyflix-secrets` | Project holding the secrets |

## The file backend is gone (0.3.0)

0.3.0 removed the `file` backend, which read the legacy `safer`-encrypted
`keys/*` files, together with its path map and `SF_SECRET_FILE_KEY` (Plan F).
Every runtime resolves from Secret Manager: the FlowForce host, the job
containers and the Shiny container set `SF_SECRET_BACKEND=gsm` explicitly, and
the host's production marker refuses every other backend.

- `SF_SECRET_BACKEND=file` stops with a message naming the removal.
- `secret_get()` keeps its `file_key` argument for this release only. Any value
  other than `NULL` stops with the same kind of message, so a caller still
  passing it, such as Billomatics' non-gsm branch, learns why instead of
  hitting "unused argument". The argument goes in the next release.

A fresh install with no environment set resolves to `gsm`, which needs
Application Default Credentials (below). Without them the first `secret_get()`
stops and says how to get them.

## Authentication

Application Default Credentials, always — never a hardcoded key path. The same
code works in three places:

```
laptop   gcloud auth application-default login
server   GOOGLE_APPLICATION_CREDENTIALS -> service-account key
GCP      metadata server, attached service account
```

That is what makes the eventual FlowForce-to-GCP move a matter of deleting one
file rather than changing code.

The credential chain is deliberately pruned to `{app_default, gce}` for the
duration of each call. gargle's default chain ends with
`credentials_user_oauth2`, which opens an interactive browser flow — in an
unattended job that hangs instead of crashing.

## Version pinning

`latest` resolves to the highest version number **regardless of state**, so a
disabled newest version makes access fail rather than fall back. For incident
response, pin:

```r
secret_get("studyflix-postgresql-connection", version = "3")
```

`version` is `"latest"` or a version number, as `"3"` or `3`. Anything else
stops before any request is made.

## Rotation in a long-running process

`secret_get()` memoises Secret Manager values for the life of the R process. A
scheduled job is a new process on every run and picks up a rotated secret by
itself. A process that lives across a rotation keeps the old value:

- **A Shiny app.** Restart the Shiny container after every rotation, as the
  rotation runbook says (`Shiny-0-studyflix-infrastructure/docs/credential-rotation.md`,
  "Shiny dashboards — NOT automatic"). Calling `secret_cache_clear()` inside
  the app is no substitute: a database pool or client the app opened with the
  old value keeps it.
- **A laptop R session.** Restart R, or empty the cache:

  ```r
  secret_cache_clear()
  ```

  The next `secret_get()` reads Secret Manager again. A connection opened before
  keeps the old credential.

## Secrets in an R dump

`dump.frames()` keeps a copy of every frame on the call stack for post-mortem
debugging. Any secret a frame holds, such as the value of `secret_get()` in a
local variable, is in that copy. It reaches disk in two ways:

- `dump.frames(to.file = TRUE)` writes `last.dump.rda` (or the `dumpto` name)
  into the working directory. With `include.GlobalEnv = TRUE` the file also
  holds the global environment, where a job script usually keeps its keys.
- Without `to.file`, the dump is kept as `last.dump` in the global environment,
  so saving the workspace writes it to `.RData`: `save.image()`,
  `q(save = "yes")`, or answering yes when an interactive session closes.

secretsR's own cache is not written either way: the frames reach it only
through the package namespace, which R saves by name, not by content.

`Rscript` never saves the workspace, so a scheduled job with
`options(error = dump.frames)` writes neither. Do not use
`dump.frames(to.file = TRUE)` in code that reads secrets, and do not save the
workspace of an interactive session that read secrets. A dump or `.RData` file
that was written anyway holds secrets: treat it like a key file and delete it.

## Development

```r
devtools::test()
options(buildtools.check = function(action) TRUE)   # if Rtools is absent
devtools::check(args = "--no-manual", error_on = "warning")
```

Integration tests hit the real project and are skipped unless
`SECRETSR_INTEGRATION=1` is set.
