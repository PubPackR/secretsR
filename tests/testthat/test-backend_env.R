test_that("the name transform matches the spec example", {
  expect_equal(secret_env_var("studyflix-postgresql-connection"),
               "SF_SECRET_STUDYFLIX_POSTGRESQL_CONNECTION")
})

test_that("the env backend returns the value", {
  withr::with_envvar(c(SF_SECRET_STUDYFLIX_TEST = "abc123"),
                     expect_equal(secret_get_env("studyflix-test"), "abc123"))
})

test_that("a missing env var errors and names the variable", {
  withr::with_envvar(c(SF_SECRET_STUDYFLIX_TEST = NA),
                     expect_error(secret_get_env("studyflix-test"), "SF_SECRET_STUDYFLIX_TEST"))
})

test_that("an empty env var is treated as missing, not as an empty secret", {
  # On Windows, setting a variable to "" unsets it, so this test would take the
  # unset path there and pass without reaching the empty-string check it is for.
  # The first expectation proves the variable is set and empty.
  skip_on_os("windows")
  withr::with_envvar(c(SF_SECRET_STUDYFLIX_TEST = ""), {
    expect_identical(Sys.getenv("SF_SECRET_STUDYFLIX_TEST", unset = NA), "")
    expect_error(secret_get_env("studyflix-test"), "SF_SECRET_STUDYFLIX_TEST")
  })
})

test_that("a name that maps to the backend switch is refused", {
  # It would return SF_SECRET_BACKEND's own value, "env", as if it were the credential.
  withr::with_envvar(c(SF_SECRET_BACKEND = "env"), {
    for (name in c("backend", "BACKEND", "Backend")) {
      expect_error(secret_get_env(name), "maps to SF_SECRET_BACKEND")
    }
  })
})

test_that("the error names the variable, not its value", {
  withr::with_envvar(c(SF_SECRET_STUDYFLIX_TEST = "abc123"), {
    msg <- tryCatch(secret_get_env("studyflix-nonexistent"), error = conditionMessage)
    expect_match(msg, "SF_SECRET_STUDYFLIX_NONEXISTENT")
    expect_false(grepl("abc123", msg, fixed = TRUE))
  })
})
