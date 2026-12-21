#' Resolve a Studyflix secret
#'
#' Single entry point for credential resolution. The source is chosen by the
#' SF_SECRET_BACKEND environment variable (spec 5.1, 5.2).
#'
#' @param name Secret name, e.g. "studyflix-billomat-api-key".
#' @param version Version to read: "latest" (the default) or a version number,
#'   as a string such as "3" or as a whole number. Pin an explicit version for
#'   incident response - a disabled newest version makes "latest" fail rather
#'   than fall back (spec 5.13).
#' @param file_key Removed with the file backend in 0.3.0. It stays in the
#'   signature for this release only, so that a caller still passing it stops
#'   with a message naming the removal rather than with "unused argument". Any
#'   value other than NULL is an error.
#' @return The secret value as a UTF-8 character scalar.
#' @export
secret_get <- function(name, version = "latest", file_key = NULL) {
  # ---- start ---- #
  # Refused, never ignored: an argument that was accepted and ignored is how the
  # env backend once served the wrong credential without an error (see the
  # version check below). Billomatics passes file_key on its non-gsm branch.
  if (!is.null(file_key)) {
    stop(paste0("secret_get(): 'file_key' belonged to the file backend, which secretsR 0.3.0 removed. ",
                "Resolve the secret from Secret Manager (SF_SECRET_BACKEND=gsm) and drop the argument."),
         call. = FALSE)
  }
  if (!is.character(name) || length(name) != 1L || is.na(name) || !nzchar(name)) {
    stop("secret_get(): 'name' must be a non-empty character scalar", call. = FALSE)
  }
  if (!grepl("^[A-Za-z0-9_-]+$", name)) {
    stop(sprintf("secret_get(): '%s' is not a valid secret name (letters, digits, hyphen, underscore only)",
                 name), call. = FALSE)
  }
  version <- secretsR_version(version)
  backend <- secretsR_backend()
  secretsR_assert_production_backend(backend)

  # Only Secret Manager has versions. The env backend used to accept a pin and
  # ignore it, so an incident-response call that pinned version 3 got whatever
  # the variable held and looked like it had worked - the
  # silent-wrong-credential class this package exists to prevent.
  if (backend != "gsm" && !identical(version, "latest")) {
    stop(sprintf(
      paste0("secret_get(): backend '%s' cannot honour version '%s' - only Secret Manager has versions. ",
             "Drop the version argument, or set SF_SECRET_BACKEND=gsm."),
      backend, version
    ), call. = FALSE)
  }

  # Everything that changes what a name resolves to belongs in the cache key,
  # or the cache serves the wrong credential - the exact failure class this
  # package exists to prevent. Switching the project would otherwise return the
  # previous one's value. The working directory is deliberately absent: it
  # changes nothing for gsm or env, and including it would turn a directory
  # change into a needless API call.
  #
  # Only gsm is cached. The cache exists to save network calls (spec 5.10), and
  # reading an environment variable costs none. Cached, the env backend would
  # keep serving a value after the variable changed or was unset, so a test that
  # sets a new value, or unsets it to check the error, would get the old one.
  cache_key <- paste(backend, secretsR_project(), name, version, sep = "|")
  if (backend == "gsm") {
    cached <- secret_cache_get(cache_key)
    if (!is.null(cached)) return(cached)
  }

  value <- switch(
    backend,
    gsm = secret_get_gsm(name, version = version),
    env = secret_get_env(name)
  )

  value <- secretsR_validate(value, name, backend)
  if (backend == "gsm") secret_cache_set(cache_key, value)
  value
}

#' Check and normalise the version argument
#'
#' Without this, a version such as NA, "", TRUE or 3.5 went into the request URL
#' and came back from Secret Manager as a misleading "pin an explicit version",
#' and c(1, 2) or NULL stopped inside another package with a message that did
#' not name the argument. A whole number becomes its string, so 3 and "3" share
#' one cache entry and 1e5 does not reach the URL as "1e+05".
#'
#' @param version What the caller passed as version.
#' @return "latest" or the version number as a character scalar.
#' @noRd
secretsR_version <- function(version) {
  # ---- start ---- #
  if (length(version) == 1L && !is.na(version)) {
    if (is.character(version) && (identical(version, "latest") || grepl("^[1-9][0-9]*$", version))) {
      return(version)
    }
    if (is.numeric(version) && is.finite(version) && version >= 1 && version == round(version)) {
      return(format(version, scientific = FALSE, trim = TRUE))
    }
  }
  stop("secret_get(): 'version' must be \"latest\" or a positive whole number such as \"3\"",
       call. = FALSE)
}

#' Enforce the return contract for every backend
#'
#' Spec 5.1 makes UTF-8 text a contract on secret_get(), not on one backend, and
#' the "no path returns NA" rule likewise. Applying both here means both
#' backends share one rule rather than each remembering it.
#'
#' An empty value is rejected for the same reason the env backend rejects one: a
#' credential that silently becomes "" fails far from its cause.
#'
#' @param value Whatever a backend returned.
#' @param name Secret name, for the message.
#' @param backend Backend name, for the message.
#' @return The value, labelled UTF-8.
#' @noRd
secretsR_validate <- function(value, name, backend) {
  # ---- start ---- #
  if (!is.character(value) || length(value) != 1L || is.na(value) || !nzchar(value)) {
    stop(sprintf("secret_get(): backend '%s' returned no usable value for '%s'",
                 backend, name), call. = FALSE)
  }
  if (!validUTF8(value)) {
    stop(sprintf("secret_get(): '%s' is not valid UTF-8; binary payloads are out of scope (spec 5.1)",
                 name), call. = FALSE)
  }
  Encoding(value) <- "UTF-8"
  value
}

#' Refuse non-production backends on a production host
#'
#' Spec 5.2's threat is an actor who can set environment variables for a job.
#' The production signal is therefore NOT env-configurable (see
#' secretsR_is_production).
#'
#' The WARN is emitted once per process per backend: a do/main*.R doing hundreds
#' of lookups would otherwise flood the FlowForce log and train people to ignore
#' the one line that matters.
#'
#' @param backend The resolved backend name.
#' @return NULL, invisibly.
#' @noRd
secretsR_assert_production_backend <- function(backend) {
  # ---- start ---- #
  if (secretsR_is_production() && backend != "gsm") {
    stop(sprintf("secret_get(): backend '%s' refused - this is a production runtime; only 'gsm' is permitted",
                 backend), call. = FALSE)
  }
  if (backend != "gsm") {
    warned_key <- paste0(".warned_", backend)
    if (is.null(secret_cache_get(warned_key))) {
      secretsR_warn(sprintf("using non-gsm backend '%s'", backend))
      secret_cache_set(warned_key, TRUE)
    }
  }
  invisible(NULL)
}

#' Emit a warning, via log4r when available
#'
#' log4r was archived from CRAN on 2026-07-14 and the server installs it from
#' the archive with a pinned version. Depending on it hard for one line would
#' make a fresh install fail dependency resolution, so it is a Suggests and we
#' degrade to base warning().
#'
#' @param msg Message text. Never a credential value.
#' @return NULL, invisibly.
#' @noRd
secretsR_warn <- function(msg) {
  # ---- start ---- #
  msg <- paste0("secretsR: ", msg)
  if (requireNamespace("log4r", quietly = TRUE)) {
    lg <- secret_cache_get(".logger")
    if (is.null(lg)) {
      lg <- log4r::logger()
      secret_cache_set(".logger", lg)
    }
    log4r::warn(lg, msg)
  } else {
    warning(msg, call. = FALSE)
  }
  invisible(NULL)
}
