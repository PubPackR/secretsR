fake_token <- function() {
  structure(list(credentials = list(access_token = "fake-token")), class = "TestToken")
}

# secretsR_token() memoises into the same cache. Without clearing, the first
# test populates .token and every later test gets a cache hit, its mock never
# fires, and its assertion passes vacuously or errors on NULL.

test_that("the token request uses exactly the cloud-platform scope", {
  secret_cache_clear()
  captured <- NULL
  local_mocked_bindings(
    gargle_token_fetch = function(scopes, ...) { captured <<- scopes; fake_token() }
  )
  secretsR_token()
  expect_equal(captured, "https://www.googleapis.com/auth/cloud-platform")
})

test_that("the live registry is pruned to app_default and gce during the call", {
  secret_cache_clear()
  seen <- NULL
  local_mocked_bindings(
    gargle_token_fetch = function(scopes, ...) {
      seen <<- names(gargle::cred_funs_list())   # the REAL registry, mid-call
      fake_token()
    }
  )
  secretsR_token()
  expect_setequal(seen, c("credentials_app_default", "credentials_gce"))
  expect_false("credentials_user_oauth2" %in% seen)
})

test_that("the registry is restored to the DEFAULT chain after the call", {
  secret_cache_clear()
  # Reset to a known-good starting point. Without this the test reads whatever
  # an earlier block left behind - and if the implementation used a global
  # cred_funs_set(), that is already the pruned list, so the assertion would
  # compare pruned to pruned and pass while the registry leaked permanently.
  gargle::cred_funs_set(gargle::cred_funs_list_default())
  before <- names(gargle::cred_funs_list())

  local_mocked_bindings(gargle_token_fetch = function(scopes, ...) fake_token())
  secretsR_token()

  expect_equal(names(gargle::cred_funs_list()), before)
  # Asserted positively: a leaked prune would remove exactly this one.
  expect_true("credentials_user_oauth2" %in% names(gargle::cred_funs_list()))
})

test_that("the registry is restored even when the token fetch errors", {
  secret_cache_clear()
  gargle::cred_funs_set(gargle::cred_funs_list_default())
  before <- names(gargle::cred_funs_list())

  local_mocked_bindings(gargle_token_fetch = function(scopes, ...) stop("boom"))
  expect_error(secretsR_token(), "boom")

  expect_equal(names(gargle::cred_funs_list()), before)
  expect_true("credentials_user_oauth2" %in% names(gargle::cred_funs_list()))
})

test_that("no credentials produces an actionable crash", {
  secret_cache_clear()
  local_mocked_bindings(gargle_token_fetch = function(scopes, ...) NULL)
  expect_error(secretsR_token(), "application-default login")
})

test_that("the access token is extracted from the gargle credential", {
  secret_cache_clear()
  expect_equal(secretsR_access_token(fake_token()), "fake-token")
  expect_error(secretsR_access_token(structure(list(), class = "TestToken")),
               "could not extract")
  expect_error(secretsR_access_token(structure(list(credentials = list(access_token = "")),
                                               class = "TestToken")),
               "could not extract")
})

test_that("a token without an access token is refused and not cached", {
  # What token_fetch() returns for a laptop whose gcloud login was revoked or has
  # expired. Cached, it failed every lookup for 50 minutes, even after a new login.
  secret_cache_clear()
  fetches <- 0L
  tokens <- list(structure(list(credentials = list(refresh_token = "fake-refresh-token")),
                           class = "TestToken"),
                 fake_token())
  local_mocked_bindings(
    gargle_token_fetch = function(scopes, ...) { fetches <<- fetches + 1L; tokens[[fetches]] }
  )
  expect_error(secretsR_token(), "application-default login")
  expect_null(secret_cache_get(".token"))
  # After the new login, the next call fetches again instead of failing from the cache.
  expect_identical(secretsR_access_token(secretsR_token()), "fake-token")
  expect_identical(fetches, 2L)
})

test_that("the first token fetch has a timeout and runs with httr verbose off", {
  secret_cache_clear()
  # A developer debugging another httr API in the same session.
  old <- httr::set_config(httr::verbose(data_in = TRUE))
  withr::defer(httr::set_config(old, override = TRUE))
  seen <- NULL
  local_mocked_bindings(
    gargle_token_fetch = function(scopes, ...) { seen <<- getOption("httr_config")$options; fake_token() }
  )
  secretsR_token()
  expect_equal(seen$timeout_ms, 15000)
  expect_false(seen$verbose)
})

test_that("gargle's debug output is off while a token is fetched, and restored after", {
  secret_cache_clear()
  withr::local_options(gargle_verbosity = "debug")
  seen <- NULL
  local_mocked_bindings(
    gargle_token_fetch = function(scopes, ...) { seen <<- gargle::gargle_verbosity(); fake_token() }
  )
  secretsR_token()
  expect_identical(seen, "info")
  expect_identical(gargle::gargle_verbosity(), "debug")
})

# ---- refreshing a cached token ----

# A laptop's authorized_user ADC is an httr::Token2.0 (gargle 1.6.1). Built with
# fake values and no cache file, cached, and aged past the 50-minute limit. Its
# refresh goes through httr's refresh_oauth2.0(), which each test replaces.
local_stale_adc_token <- function() {
  tok <- httr::Token2.0$new(
    endpoint = httr::oauth_endpoints("google"),
    app = httr::oauth_app("google", "fake-client-id", "fake-client-secret"),
    credentials = list(access_token = "old-access-token", refresh_token = "fake-refresh-token"),
    cache_path = FALSE,
    params = list(scope = "x", as_header = TRUE)
  )
  secret_cache_clear()
  secret_cache_set(".token", tok)
  secret_cache_set(".token_minted_at", Sys.time() - 60 * 60)
  tok
}

refreshed_credentials <- function(endpoint, app, credentials, ...) {
  utils::modifyList(credentials, list(access_token = "new-access-token"))
}

test_that("a successful refresh keeps the token and restarts its clock", {
  local_stale_adc_token()
  local_mocked_bindings(refresh_oauth2.0 = refreshed_credentials, .package = "httr")
  local_mocked_bindings(gargle_token_fetch = function(scopes, ...) stop("must not fetch anew"))
  expect_identical(secretsR_access_token(secretsR_token()), "new-access-token")
  expect_false(secretsR_token_stale())
})

test_that("a refresh Google rejects with only a warning counts as failed and re-authenticates", {
  # httr's answer to invalid_grant (login revoked or expired): a warning, no
  # error, and the old access token left in place.
  local_stale_adc_token()
  local_mocked_bindings(
    refresh_oauth2.0 = function(...) {
      warning("Unable to refresh token: invalid_grant", call. = FALSE)
      NULL
    },
    .package = "httr"
  )
  warned <- character(); fetches <- 0L
  local_mocked_bindings(
    secretsR_warn = function(msg) warned <<- c(warned, msg),
    gargle_token_fetch = function(scopes, ...) { fetches <<- fetches + 1L; fake_token() }
  )
  expect_no_warning(tok <- secretsR_token())
  expect_identical(secretsR_access_token(tok), "fake-token")
  expect_identical(fetches, 1L)
  expect_length(grep("token refresh failed .*invalid_grant", warned), 1)
})

test_that("a refresh that errors re-authenticates", {
  local_stale_adc_token()
  local_mocked_bindings(refresh_oauth2.0 = function(...) stop("connection reset"), .package = "httr")
  warned <- character()
  local_mocked_bindings(
    secretsR_warn = function(msg) warned <<- c(warned, msg),
    gargle_token_fetch = function(scopes, ...) fake_token()
  )
  expect_identical(secretsR_access_token(secretsR_token()), "fake-token")
  expect_length(grep("token refresh failed .*connection reset", warned), 1)
})

test_that("a refresh that leaves no access token re-authenticates", {
  # No warning and no error, but no access token either. httr's own refresh
  # cannot end like this; the check is there for token types not yet seen.
  # Without it, such a token would sit in the cache as fresh for 50 minutes.
  local_stale_adc_token()
  local_mocked_bindings(
    refresh_oauth2.0 = function(endpoint, app, credentials, ...) {
      list(refresh_token = credentials$refresh_token)
    },
    .package = "httr"
  )
  fetches <- 0L
  local_mocked_bindings(
    gargle_token_fetch = function(scopes, ...) { fetches <<- fetches + 1L; fake_token() }
  )
  expect_identical(secretsR_access_token(secretsR_token()), "fake-token")
  expect_identical(fetches, 1L)
})

test_that("the refresh has the token fetch's timeout and runs with httr verbose off", {
  local_stale_adc_token()
  old <- httr::set_config(httr::verbose(data_in = TRUE))
  withr::defer(httr::set_config(old, override = TRUE))
  seen <- NULL
  local_mocked_bindings(
    refresh_oauth2.0 = function(endpoint, app, credentials, ...) {
      seen <<- getOption("httr_config")$options
      refreshed_credentials(endpoint, app, credentials)
    },
    .package = "httr"
  )
  secretsR_token()
  expect_equal(seen$timeout_ms, 15000)
  expect_false(seen$verbose)
})
