test_that("backend defaults to gsm when unset", {
  withr::with_envvar(c(SF_SECRET_BACKEND = NA), expect_equal(secretsR_backend(), "gsm"))
})

test_that("the removed file backend is refused with a message naming the removal", {
  withr::with_envvar(c(SF_SECRET_BACKEND = "file"),
                     expect_error(secretsR_backend(), "removed in secretsR 0.3.0"))
})

test_that("backend reads the environment variable", {
  withr::with_envvar(c(SF_SECRET_BACKEND = "gsm"), expect_equal(secretsR_backend(), "gsm"))
})

test_that("an unknown backend is rejected loudly", {
  withr::with_envvar(c(SF_SECRET_BACKEND = "s3"), expect_error(secretsR_backend(), "SF_SECRET_BACKEND"))
})

test_that("an empty backend variable falls back to the default", {
  # On Windows, setting a variable to "" unsets it, so this test would take the
  # unset path there. The first expectation proves the variable is set and empty.
  skip_on_os("windows")
  withr::with_envvar(c(SF_SECRET_BACKEND = ""), {
    expect_identical(Sys.getenv("SF_SECRET_BACKEND", unset = NA), "")
    expect_equal(secretsR_backend(), "gsm")
  })
})

test_that("project defaults, and honours an explicit value", {
  withr::with_envvar(c(SF_GSM_PROJECT = NA), expect_equal(secretsR_project(), "studyflix-secrets"))
  withr::with_envvar(c(SF_GSM_PROJECT = "other-proj"), expect_equal(secretsR_project(), "other-proj"))
})

test_that("an empty project variable falls back to the default", {
  # Skipped on Windows for the same reason as the empty backend variable above.
  skip_on_os("windows")
  withr::with_envvar(c(SF_GSM_PROJECT = ""), {
    expect_identical(Sys.getenv("SF_GSM_PROJECT", unset = NA), "")
    expect_equal(secretsR_project(), "studyflix-secrets")
  })
})

test_that("secret_backend() reports the resolved backend", {
  withr::with_envvar(c(SF_SECRET_BACKEND = "env"), expect_identical(secret_backend(), "env"))
  withr::with_envvar(c(SF_SECRET_BACKEND = "gsm"), expect_identical(secret_backend(), "gsm"))
})

test_that("secret_backend() defaults to gsm and rejects an unknown value", {
  # It is the same resolution secret_get() uses, deliberately: a consumer that
  # branches on the backend must not be able to disagree with the dispatcher
  # about what the backend is.
  withr::with_envvar(c(SF_SECRET_BACKEND = NA), expect_identical(secret_backend(), "gsm"))
  withr::with_envvar(c(SF_SECRET_BACKEND = "s3"), expect_error(secret_backend(), "SF_SECRET_BACKEND"))
  withr::with_envvar(c(SF_SECRET_BACKEND = "file"), expect_error(secret_backend(), "removed"))
})

test_that("secret_backend() is exported", {
  # Consumers reaching secretsR::: is how the resolution rules drift out of sync.
  expect_true("secret_backend" %in% getNamespaceExports("secretsR"))
})
