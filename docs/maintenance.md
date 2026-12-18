<!--
SPDX-FileCopyrightText: 2026 Mattermost, Inc.
SPDX-License-Identifier: MIT
-->

# Mattermost fork: maintenance

The `mattermost-v2` branch is Mattermost's fork of
[eclipse-keypont/crypto11](https://github.com/eclipse-keypont/crypto11), on v2, for the
[KMD plugin](https://github.com/mattermost/mattermost-plugin-kmd). The module path stays
`github.com/eclipse-keypont/crypto11/v2`, so KMD imports the upstream path and a `replace` in its
`go.mod` points it here; deleting the `replace` returns KMD to upstream.

## Upstream base

Tag `v2.0.3` (`1dc0243`). Everything else here is upstream's.

## Branches

- `master` is an unchanged copy of upstream's `master`. Nothing of Mattermost's goes on it; it is
  brought up to date with GitHub's "Sync fork".
- `mattermost-v2` is the branch KMD pins. It started at the upstream base above. Mattermost's
  changes reach it only through reviewed pull requests, merged with a merge commit, so every commit
  KMD has pinned stays on the branch.

## What the fork changes, and why

Three patches. KMD needs each for a contract v2 doesn't give it, and each has a test that fails
on `v2.0.3`.

1. **`SealError`** (`aead.go`, `aead_seal_error_test.go`). `AEAD.Seal` can't return an error, so
   it panics. Upstream panics with the bare error for every failure of its session or of the
   token. The fork panics with `&SealError{Err: err}` for all of them: failing to get a session (a
   closing Context, the pool, `C_OpenSession`, a lost login, a changed token), a native error from
   the operation, and the token-behaviour errors (`errBadGCMNonceSize`, `errGCMIVNotGenerated`,
   `errAEADOutputLength`). KMD recovers `*SealError` and nothing else, so a token fault is a fixed
   error and a programmer bug still crashes. `Unwrap` returns the cause, which keeps its
   `pkcs11.Error`. The nonce-length panic (`errGCMNonceLength`, a caller bug raised before a
   session is taken) stays unmarked. `TestGCMIVFromHSMNotGenerated` changed to expect the marked
   error.
2. **`Config.RequireFreshLogin`** (`crypto11.go`, `login.go`, `fresh_login_test.go`). When set,
   `CKR_USER_ALREADY_LOGGED_IN` from `C_Login` is returned (wrapped with `%w`) instead of being
   accepted, whatever v2's login record says. Without it, a Context takes over another Context's
   login in the same process when the PIN digests match, so it can't prove that its own PIN is
   right. `Configure` refuses the option together with `LoginNotSupported`, before it loads the
   module. A successful fresh login sets the Context's `freshLogin` flag.
3. **`Context.LogoutAndClose`** (`crypto11.go`, `fresh_login_test.go`). Runs `Close`'s teardown
   inside the same `closeOnce` (so it waits for operations in flight and closes the pool), with
   `C_Logout` on the persistent session before that session closes. It returns the logout error,
   joined with whatever `Close` returns. On a Context that wasn't configured with
   `RequireFreshLogin`, or one that is already closed, it returns an error and does nothing else.
   It leaves the login record alone: the next successful `C_Login` replaces it. PKCS#11 logout ends
   every session's login on the token, so KMD uses it only to undo the login of a one-off PIN
   check.

`docs/maintenance.md` (this file) is the fourth change, and `.github/workflows/mattermost-v2.yml`
(see Tests) the fifth. `.github/workflows/release.yml` is deleted: it publishes a signed GitHub
Release on any `v*` tag, which must never happen under the `mattermost` organization for this fork.
A tag runs the workflow file of the commit it points at, and `master` and upstream's tags still have
`release.yml`, so the deletion is only a backstop: the repository's settings are what stop it. A tag
ruleset blocks creating `v*` tags, and the workflows on `master` are disabled. Upstream's other
workflows are triggered for `master` (pushes, pull requests, schedules), not for this branch.

Dropped from the v1 fork because v2 already has them: the nonce-length checks, `%w` wrapping in
the AEAD code, and closing the persistent session when `Configure` fails. Dropped because KMD owns
its SoftHSM fixture now: `testdata/softhsm/` and the `native` workflow. The v1 fork's shim-driven
tests of logout and close failures have no replacement.

## Tests

Upstream's `TestMain` runs no ordinary test when `PKCS11_MODULE` is empty, so a run without it
passes while testing nothing. Run with a module and read the result by test name:

```sh
PKCS11_MODULE=/path/to/libsofthsm2.so go test -race -count=1 -json ./... > out.json
```

and check that each of `TestSealErrorFromCallback`, `TestSealErrorFromSession`,
`TestSealErrorCause`, `TestRequireFreshLoginRefusesExistingLogin`,
`TestRequireFreshLoginNeedsLogin`, `TestRequireFreshLoginConcurrentCandidates` and
`TestLogoutAndClose` reports `pass`. Run them against a SoftHSMv2 `main` build with OpenSSL 3.5
(`.github/actions/setup-softhsmv2-pqc` says how upstream builds one); the P17 run used KMD's
SoftHSM fixture image, which has that build.

`.github/workflows/mattermost-v2.yml` runs the whole suite that way, with upstream's setup action,
on every pull request into `mattermost-v2` and every push to it. The setup action fails the job if
it can't build the module, so the tests never run without one.

## Taking a later v2 release

1. `git fetch upstream --tags`, then on a new branch from `mattermost-v2`, `git merge vX.Y.Z`. The
   patches touch `aead.go`, `crypto11.go` and `login.go`; expect conflicts around `Seal`'s final
   `panic`, `Configure`'s login block and `Close`, and on `.github/workflows/release.yml` if
   upstream changed it (keep it deleted).
2. Run the tests above. Check that upstream hasn't added what a patch does (a `SealError`-like
   marker, a fresh-login option) and, if it has, drop that patch.
3. Push the branch to `origin` and open a pull request into `mattermost-v2`; merge it with a merge
   commit once reviewed and the Mattermost v2 tests pass. **Never push tags to this repository, and never push anything to
   `upstream`.**
4. In KMD: get the pseudo-version with `go list -m -json github.com/mattermost/crypto11/v2@<commit>`
   (`go get` of that path objects that the module declares the eclipse path), write it into the
   `replace` in `go.mod`, run `go mod tidy`, and run KMD's suites.

The fork has no tags, so the pseudo-version Go computes is not based on a `v2.0.x` tag.
