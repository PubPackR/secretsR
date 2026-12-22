SECRETSR_SCOPE <- "https://www.googleapis.com/auth/cloud-platform"
SECRETSR_TOKEN_MAX_AGE_MINS <- 50

#' Seam around gargle::token_fetch() so tests can mock it
#'
#' testthat cannot mock bindings in another package's namespace.
#'
#' @param scopes OAuth scopes.
#' @param ... Passed to gargle.
#' @return A gargle token, or NULL.
#' @noRd
gargle_token_fetch <- function(scopes, ...) {
  # ---- start ---- #
  gargle::token_fetch(scopes = scopes, ...)
}

#' The pruned credential chain
#'
#' gargle's default chain ends with credentials_user_oauth2, which opens an
#' interactive browser flow - in an unattended FlowForce job that hangs instead
#' of crashing (spec 5.3).
#'
#' NOTE: token_fetch() has no cred_funs argument. Its signature is
#' token_fetch(scopes, ...) and ... is forwarded TO each credential function,
#' not used to select them. Pruning must go through the registry, and must use
#' local_cred_funs() rather than cred_funs_set(): a session-global set would
#' permanently strip the chain for bigrquery/googlesheets4 in the same process.
#'
#' Spec 5.3's chain is "{app_default, gce} plus byo_oauth2 for CI". The CI half
#' is NOT implemented: credentials_byo_oauth2() requires a Token2.0 object in its
#' token argument, which token_fetch() cannot supply, so registering it bare
#' produces a function that always fails and is silently skipped. CI is deferred
#' to Plan C3 using spec 5.11 option 2.
#'
#' Each function is wrapped by secretsR_record_network_failure(), so a network
#' failure inside it is recorded in `failures` before token_fetch() turns it into
#' NULL. The names stay gargle's.
#'
#' @param failures Environment the wrappers record a network failure into; a fresh
#'   one per token fetch.
#' @return Named list of gargle credential functions.
#' @noRd
secretsR_cred_funs <- function(failures = new.env(parent = emptyenv())) {
  # ---- start ---- #
  list(
    credentials_app_default = secretsR_record_network_failure(gargle::credentials_app_default, failures),
    credentials_gce         = secretsR_record_network_failure(gargle::credentials_gce, failures)
  )
}

#' Wrap a credential function so a network failure inside it is recorded
#'
#' gargle::token_fetch() catches every error of a credential function and returns
#' NULL, so a refused connection, a timeout or a name that does not resolve would
#' otherwise be explained from the disk alone: as a rejected key or a missing login.
#' A calling handler sees the error before token_fetch() catches it, records its
#' kind, and lets it continue; what the function returns or raises is unchanged.
#' An error caught inside the function (is_gce() probing the metadata server off
#' GCE) never reaches it: R finds the inner exiting handler first. That is R's
#' guarantee, not this code's, so no test asserts it; one that tried could not fail.
#'
#' Only the condition's class is recorded, never its message: for a damaged key
#' file an error message can quote bytes of the private key. httr raises curl's
#' errors as they are, classed curl_error_<code> under curl_error.
#'
#' @param fun A gargle credential function.
#' @param failures Environment to record into: `network` holds the kind of the
#'   first network failure.
#' @return A credential function taking `scopes` and `...`, as token_fetch() calls it.
#' @noRd
secretsR_record_network_failure <- function(fun, failures) {
  # ---- start ---- #
  force(fun)
  force(failures)
  function(scopes = NULL, ...) {
    withCallingHandlers(
      fun(scopes, ...),
      curl_error = function(cond) {
        if (is.null(failures$network)) failures$network <- secretsR_network_failure_kind(cond)
      }
    )
  }
}

#' The kind of a network failure, from its condition class
#'
#' @param cond A condition of class curl_error.
#' @return curl's error code name without its prefix, as "couldnt_connect", or
#'   "unknown" when the condition carries no specific code.
#' @noRd
secretsR_network_failure_kind <- function(cond) {
  # ---- start ---- #
  hit <- grep("^curl_error_.", class(cond), value = TRUE)
  if (length(hit) == 0) return("unknown")
  sub("^curl_error_", "", hit[1])
}

#' Is the cached token old enough to need refreshing?
#'
#' Based on our own mint timestamp rather than the token's can_refresh(), which
#' is hardcoded TRUE for TokenServiceAccount and always TRUE for an
#' authorized_user ADC. Refreshing on every cache miss would sign a fresh JWT and
#' POST to Google once per secret, reintroducing on the auth side the network
#' dependency spec 5.10 asks us to memoise away.
#'
#' @return TRUE if the token should be refreshed or re-minted.
#' @noRd
secretsR_token_stale <- function() {
  # ---- start ---- #
  minted <- secret_cache_get(".token_minted_at")
  if (is.null(minted)) return(TRUE)
  as.numeric(difftime(Sys.time(), minted, units = "mins")) > SECRETSR_TOKEN_MAX_AGE_MINS
}

#' Explain why no credential could be obtained
#'
#' token_fetch() wraps every credential function in tryCatch and returns NULL, so
#' a malformed key, an unreadable key, a revoked key and no key at all are
#' indistinguishable at that point. Without this, every production auth failure
#' would report "run gcloud auth application-default login" - useless on a
#' server, and actively misleading when the real cause is a 0400 key the
#' container uid cannot read.
#'
#' A network failure comes first: the disk cannot explain it, and every other
#' message here sends the reader to the key or the login, which Google never got
#' to check.
#'
#' A gcloud login passed through GOOGLE_APPLICATION_CREDENTIALS (type
#' authorized_user) gets the login advice. Every other type keeps the key and
#' clock advice of the last branch, which is written for a service-account key.
#'
#' @param network_failure The kind of network failure the credential functions
#'   recorded (secretsR_record_network_failure()), or NULL if none did.
#' @return A character message. Never contains key contents.
#' @noRd
secretsR_no_credentials_message <- function(network_failure = NULL) {
  # ---- start ---- #
  if (!is.null(network_failure)) {
    return(paste(
      sprintf("could not reach Google to fetch an access token (network error: %s).", network_failure),
      "This is a network problem, not a key or login problem: check this host's DNS,",
      "proxy settings and outbound HTTPS to oauth2.googleapis.com, then retry.",
      sep = "\n"
    ))
  }
  gac <- Sys.getenv("GOOGLE_APPLICATION_CREDENTIALS", unset = "")
  if (!nzchar(gac)) {
    return(paste(
      "no Application Default Credentials found, and GOOGLE_APPLICATION_CREDENTIALS is not set.",
      "On a laptop run: gcloud auth application-default login",
      "On a server point GOOGLE_APPLICATION_CREDENTIALS at the service-account key.",
      sep = "\n"
    ))
  }
  if (!file.exists(gac)) {
    return(sprintf("GOOGLE_APPLICATION_CREDENTIALS points at '%s', which does not exist.", gac))
  }
  if (file.access(gac, mode = 4) != 0) {
    return(sprintf(
      paste0("GOOGLE_APPLICATION_CREDENTIALS '%s' exists but is not readable by this process ",
             "(uid mismatch on a 0400 key?)."),
      gac
    ))
  }
  # Silent on purpose (H21): the NULL becomes the "not valid ... JSON" message below.
  # jsonlite's own error quotes the bytes around the parse error, which in a key file can
  # be part of the private key, so it must not reach a log.
  parsed <- tryCatch(jsonlite::fromJSON(gac), error = function(e) NULL)  # nolint: silent_error_handler_linter.
  if (is.null(parsed) || is.null(parsed$type)) {
    return(sprintf("GOOGLE_APPLICATION_CREDENTIALS '%s' is readable but is not valid service-account key JSON.", gac))
  }
  # Whatever made token_fetch() return NULL for a gcloud login, the cure is a new
  # login, and Google may never have seen the file. The key and clock advice below
  # would send the reader the wrong way.
  if (identical(parsed$type, "authorized_user")) {
    return(paste(
      sprintf("the gcloud login in GOOGLE_APPLICATION_CREDENTIALS ('%s') gave no access token.", gac),
      "It has expired, was revoked, or the file is incomplete.",
      "Run gcloud auth application-default login, then unset GOOGLE_APPLICATION_CREDENTIALS",
      "or point it at the new login file: the variable is read before gcloud's default login.",
      sep = "\n"
    ))
  }
  template <- paste(
    "the service-account key at '%s' was rejected by Google.",
    "Common causes: the key was revoked or deleted, the service account is disabled,",
    "or this host's clock has drifted - service-account auth is JWT-signed and clock-sensitive.",
    sep = "\n"
  )
  sprintf(template, gac)
}

#' The httr settings every token request runs under
#'
#' Applied to the first token fetch and to every refresh, because both POST to
#' Google's token endpoint.
#'
#' timeout: gargle/httr use curl's default 300s connect timeout. In a container
#' whose egress is DROPped rather than REJECTed, an unbounded token request hangs
#' for minutes - the same hang-instead-of-crash failure the pruned credential
#' chain exists to prevent, one layer down. A refresh is no exception: it happens
#' in exactly the long-running processes (Shiny, jobs over 50 minutes) where a
#' hang stalls everything else.
#'
#' verbose = FALSE: httr::with_config() ADDS to the session's global config
#' rather than replacing it, so an httr::set_config(httr::verbose()) left over
#' from debugging another API would print the token request - the signed JWT
#' assertion on a server, the ADC refresh token and client secret on a laptop,
#' and the returned access token. This is the httr twin of the httr2 verbosity
#' pinned in gsm_perform().
#'
#' @return An httr request config.
#' @noRd
secretsR_httr_config <- function() {
  # ---- start ---- #
  c(httr::timeout(15), httr::config(verbose = FALSE))
}

#' Fetch an Application Default Credentials token for Secret Manager
#'
#' @return A gargle token.
#' @noRd
secretsR_token <- function() {
  # ---- start ---- #
  cached <- secret_cache_get(".token")
  if (!is.null(cached) && !secretsR_token_stale()) return(cached)

  # At "debug" gargle logs the message of every error its credential functions
  # raise. For a damaged key file that is jsonlite's parse error, which quotes the
  # bytes around the fault - part of the private key. The same leak the silent
  # handlers in secretsR_no_credentials_message() exist to prevent. Scoped to this
  # call, like the credential chain below.
  gargle::local_gargle_verbosity("info")

  if (!is.null(cached) && inherits(cached, "Token2.0")) {
    # Never swallow a failed refresh. A revoked key, clock skew or a network blip
    # would otherwise leave a STALE bearer in play, surfacing later as a 401
    # attributed to the wrong cause. A warning counts as a failure too: when
    # Google rejects an authorized_user refresh (invalid_grant), httr only warns,
    # returns without an error and leaves the old access token in place.
    refresh_failed <- function(cond) {
      secretsR_warn(sprintf("token refresh failed (%s); re-authenticating",
                            conditionMessage(cond)))
      FALSE
    }
    refreshed <- tryCatch({
      httr::with_config(secretsR_httr_config(), cached$refresh())
      !is.null(secretsR_bearer(cached))
    }, warning = refresh_failed, error = refresh_failed)
    if (refreshed) {
      secret_cache_set(".token_minted_at", Sys.time())
      return(cached)
    }
    secret_cache_set(".token", NULL)
  }

  # Scoped to this call only. A session-global cred_funs_set() would change
  # behaviour for bigrquery/googlesheets4 running in the same process.
  # `failures` is new for every fetch, so a network failure of an earlier call
  # cannot explain a later one.
  failures <- new.env(parent = emptyenv())
  gargle::local_cred_funs(funs = secretsR_cred_funs(failures), action = "replace")

  token <- httr::with_config(
    secretsR_httr_config(),
    gargle_token_fetch(scopes = SECRETSR_SCOPE)
  )
  if (is.null(token)) stop(secretsR_no_credentials_message(failures$network), call. = FALSE)
  # Checked before caching. An authorized_user ADC whose login was revoked or has
  # expired comes back from token_fetch() as a token WITHOUT an access token (gargle
  # passes the refresh warning through rather than returning NULL). Cached, it
  # would fail every lookup for 50 minutes, even after the user logs in again.
  if (is.null(secretsR_bearer(token))) {
    stop(paste0("the Application Default Credentials yielded no access token, typically because ",
                "the gcloud login has expired or was revoked. ",
                "On a laptop run: gcloud auth application-default login"),
         call. = FALSE)
  }

  secret_cache_set(".token", token)
  secret_cache_set(".token_minted_at", Sys.time())
  token
}

#' The bearer string of a gargle token, or NULL if it has none
#'
#' Separate because gargle's credential classes nest differently. Verified
#' 2026-08-18 against both an authorized_user ADC and a service-account key
#' (TokenServiceAccount): both populate credentials$access_token, so the first
#' branch is the one that applies in practice. The second is a defensive fallback
#' for types not yet encountered. (gargle 1.6.1 builds the authorized_user ADC as
#' an httr::Token2.0, not a gargle Gargle2.0.)
#'
#' @param tok A gargle token.
#' @return The access token as a non-empty character scalar, or NULL.
#' @noRd
secretsR_bearer <- function(tok) {
  # ---- start ---- #
  candidates <- list(tok$credentials$access_token, tok$auth_token$credentials$access_token)
  for (x in candidates) {
    if (is.character(x) && length(x) == 1L && !is.na(x) && nzchar(x)) return(x)
  }
  NULL
}

#' Extract the bearer string from a gargle token
#'
#' @param tok A gargle token.
#' @return The access token as a character scalar.
#' @noRd
secretsR_access_token <- function(tok) {
  # ---- start ---- #
  bearer <- secretsR_bearer(tok)
  if (is.null(bearer)) {
    stop("could not extract an access token from the gargle credential", call. = FALSE)
  }
  bearer
}

#' Seam around the HTTP round trip so tests can mock it
#'
#' verbosity is pinned rather than left to httr2's default, which reads
#' getOption("httr2_verbosity") / HTTR2_VERBOSITY from the process. At level 2 or
#' 3 httr2 prints the decoded response body - and on this one call the response
#' body IS the credential. A stale HTTR2_VERBOSITY in a FlowForce job, or a
#' developer debugging an unrelated API in the same session, would otherwise
#' write every resolved secret into a log that is not treated as a secret store.
#' It stays an argument so deliberate debugging can opt in; nothing reads it from
#' the environment.
#'
#' @param req An httr2 request.
#' @param verbosity httr2 verbosity level. Pinned to 0 - see above.
#' @return The parsed JSON body.
#' @noRd
gsm_perform <- function(req, verbosity = 0) {
  # ---- start ---- #
  httr2::resp_body_json(httr2::req_perform(req, verbosity = verbosity))
}

#' The HTTP status of an httr2 error, from its class rather than its response
#'
#' Read off the condition class instead of resp_status(e$resp): the response is
#' absent from a condition raised by anything other than a completed round trip,
#' and a handler that errors while reporting an error loses the diagnosis it
#' existed to give.
#'
#' @param e An httr2_http condition.
#' @return The status as a character scalar, or "unknown".
#' @noRd
secretsR_http_status <- function(e) {
  # ---- start ---- #
  hit <- grep("^httr2_http_[0-9]+$", class(e), value = TRUE)
  if (length(hit) == 0L) return("unknown")
  sub("^httr2_http_", "", hit[1])
}

#' Read a secret from Google Secret Manager
#'
#' @param name Secret name.
#' @param version Version to read. "latest" resolves to the highest version
#'   number regardless of state - a disabled newest version makes access fail
#'   rather than fall back, so pin an explicit version for incident response
#'   (spec 5.13).
#' @return Secret value as a character scalar. UTF-8 validation and labelling
#'   happen centrally in secret_get(), so both backends share one rule.
#' @noRd
secret_get_gsm <- function(name, version = "latest") {
  # ---- start ---- #
  project <- secretsR_project()
  url <- sprintf(
    "https://secretmanager.googleapis.com/v1/projects/%s/secrets/%s/versions/%s:access",
    project,
    utils::URLencode(name, reserved = TRUE),
    utils::URLencode(as.character(version), reserved = TRUE)
  )
  req <- httr2::request(url)
  req <- httr2::req_auth_bearer_token(req, secretsR_access_token(secretsR_token()))
  # Bounded so a stalled TLS connection crashes rather than hangs.
  req <- httr2::req_timeout(req, seconds = 10)
  # httr2's default is_transient is 429/503 ONLY, and retry_on_failure defaults
  # to FALSE - so out of the box neither a 500 nor the req_timeout() above is
  # ever retried, and the ten-second bound that exists to stop a hang turns every
  # stalled connection into an immediate hard failure instead of a retried blip.
  # Retrying is safe here specifically because versions/{v}:access is an
  # idempotent GET; do not copy this policy to a mutating call. max_seconds
  # bounds the whole retry budget: R is single-threaded, so an unbounded retry
  # inside a Shiny app stalls every session, not just this one.
  req <- httr2::req_retry(
    req,
    max_tries = 3,
    max_seconds = 40,
    retry_on_failure = TRUE,
    is_transient = function(resp) {
      httr2::resp_status(resp) %in% c(408, 429, 500, 502, 503, 504)
    }
  )

  body <- tryCatch(
    gsm_perform(req),
    httr2_http_401 = function(e) {
      secret_cache_set(".token", NULL)
      secret_cache_set(".token_minted_at", NULL)
      stop(sprintf(
        paste0("GSM: authentication rejected for '%s'. The cached token has been discarded; ",
               "the next call will re-authenticate."),
        name
      ), call. = FALSE)
    },
    httr2_http_403 = function(e) {
      stop(sprintf(
        paste0("GSM: access denied for '%s' in project '%s'. ",
               "The calling principal needs roles/secretmanager.secretAccessor on this secret."),
        name, project
      ), call. = FALSE)
    },
    httr2_http_404 = function(e) {
      stop(sprintf(
        "GSM: secret '%s' (version %s) not found in project '%s'.",
        name, version, project
      ), call. = FALSE)
    },
    httr2_http_400 = function(e) {
      stop(sprintf(
        paste0("GSM: bad request for '%s' version %s. ",
               "If the newest version is disabled, 'latest' fails - pin an explicit version."),
        name, version
      ), call. = FALSE)
    },
    # Listed last so the specific handlers above win - tryCatch takes the first
    # matching handler in argument order, and these are keyed on the parent
    # classes. A terminal `error =` handler would instead re-wrap the four
    # messages above; keying on the httr2 classes cannot, because the message
    # they raise is a plain simpleError. Without these, an exhausted 500 or a
    # dropped connection surfaces as "HTTP 500 Internal Server Error." naming
    # neither the secret nor the project - useless in a job resolving eight.
    httr2_http = function(e) {
      stop(sprintf(
        paste0("GSM: request for '%s' version %s failed after retries with HTTP %s in project '%s'. ",
               "Check the Secret Manager service status."),
        name, version, secretsR_http_status(e), project
      ), call. = FALSE)
    },
    httr2_failure = function(e) {
      stop(sprintf(
        paste0("GSM: could not reach Secret Manager for '%s' after retries (%s). ",
               "Check network and DNS from this host."),
        name, conditionMessage(e)
      ), call. = FALSE)
    }
  )

  data <- body$payload$data
  if (is.null(data) || !is.character(data)) {
    stop(sprintf("GSM: unexpected response shape for '%s' version %s (no payload.data)",
                 name, version), call. = FALSE)
  }
  raw_payload <- jsonlite::base64_dec(data)
  # rawToChar() must not see a NUL: its built-in error embeds the decoded bytes
  # verbatim and untruncated, putting the credential itself into an unattended
  # job's log. That is the one path in this package that would leak a plaintext,
  # and it fires before secretsR_validate() ever runs. A trailing NUL is rejected
  # too - rawToChar() strips it silently, so the value returned would differ from
  # the value stored, and a NUL in a credential means it was uploaded mis-encoded
  # (a UTF-16 file from a PowerShell redirect) rather than that it is binary.
  if (any(raw_payload == as.raw(0))) {
    stop(sprintf("GSM: secret '%s' version %s contains NUL bytes; binary payloads are out of scope (spec 5.1)",
                 name, version), call. = FALSE)
  }
  rawToChar(raw_payload)
}
