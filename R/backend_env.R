#' Map a secret name to its environment variable name
#'
#' Upper-case, hyphens to underscores, prefixed (spec 5.1). The mapping is not
#' one-to-one: "studyflix-x", "studyflix_x" and "STUDYFLIX-X" all read
#' SF_SECRET_STUDYFLIX_X, although in Secret Manager they are three secrets.
#'
#' @param name Secret name.
#' @return Environment variable name.
#' @noRd
secret_env_var <- function(name) {
  # ---- start ---- #
  paste0("SF_SECRET_", toupper(gsub("-", "_", name, fixed = TRUE)))
}

#' Read a secret from the environment
#'
#' Break-glass and unit-test backend only. Not a deployment mechanism.
#'
#' An empty value is treated as missing: a credential that silently becomes ""
#' fails far from its cause.
#'
#' A name that maps to SF_SECRET_BACKEND ("backend", in any case) is refused:
#' it would return the backend switch itself ("env") as if it were the
#' credential.
#'
#' @param name Secret name.
#' @return Secret value as a character scalar.
#' @noRd
secret_get_env <- function(name) {
  # ---- start ---- #
  var <- secret_env_var(name)
  if (identical(var, "SF_SECRET_BACKEND")) {
    stop(sprintf("env backend: the name '%s' maps to SF_SECRET_BACKEND, the backend switch itself", name),
         call. = FALSE)
  }
  value <- Sys.getenv(var, unset = NA_character_)
  if (is.na(value) || !nzchar(value)) {
    stop(sprintf("env backend: %s is not set or is empty", var), call. = FALSE)
  }
  value
}
