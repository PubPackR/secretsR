.secretsR_cache <- new.env(parent = emptyenv())

#' Read a cached value
#'
#' inherits = FALSE is required on both exists() and get(): without it, get()
#' escapes to the package namespace and returns a same-named function.
#'
#' @param key Cache key.
#' @return The cached value, or NULL.
#' @noRd
secret_cache_get <- function(key) {
  # ---- start ---- #
  if (exists(key, envir = .secretsR_cache, inherits = FALSE)) {
    get(key, envir = .secretsR_cache, inherits = FALSE)
  } else {
    NULL
  }
}

#' Store a value in the per-process cache
#'
#' @param key Cache key.
#' @param value Value to cache.
#' @return The value, invisibly.
#' @noRd
secret_cache_set <- function(key, value) {
  # ---- start ---- #
  assign(key, value, envir = .secretsR_cache)
  invisible(value)
}

#' Empty the per-process secret cache
#'
#' The next `secret_get()` call in this process reads Secret Manager again, so a
#' laptop R session can pick up a rotated secret without restarting R. A
#' connection opened before keeps the old credential. It is no fix for a Shiny
#' app: restart the Shiny container instead (README, "Rotation in a long-running
#' process").
#'
#' @return NULL, invisibly.
#' @export
secret_cache_clear <- function() {
  # ---- start ---- #
  rm(list = ls(.secretsR_cache, all.names = TRUE), envir = .secretsR_cache)
  invisible(NULL)
}
