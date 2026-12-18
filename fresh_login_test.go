// SPDX-FileCopyrightText: 2026 Mattermost, Inc.
// SPDX-License-Identifier: MIT

package crypto11

import (
	"errors"
	"sync"
	"testing"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requireAlreadyLoggedIn asserts that err is, or wraps, CKR_USER_ALREADY_LOGGED_IN.
func requireAlreadyLoggedIn(t testing.TB, err error) {
	t.Helper()
	require.Error(t, err)
	var native pkcs11.Error
	require.Truef(t, errors.As(err, &native), "no pkcs11.Error in %v", err)
	require.Equal(t, pkcs11.Error(pkcs11.CKR_USER_ALREADY_LOGGED_IN), native)
}

func freshConfig(t testing.TB) *Config {
	cfg := testConfig(t)
	cfg.RequireFreshLogin = true
	cfg.MaxSessions = 2
	return cfg
}

// TestRequireFreshLoginRefusesExistingLogin: a Context that finds the token logged in by another
// Context with the same PIN, which v2 accepts through its login record, is refused when it
// requires a fresh login, and the refusal logs nothing out.
func TestRequireFreshLoginRefusesExistingLogin(t *testing.T) {
	a, err := Configure(testConfig(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = a.Close() })
	skipIfMechUnsupported(t, a, pkcs11.CKM_AES_GCM)
	key, err := a.GenerateSecretKey(randomBytes(), 256, CipherAES)
	require.NoError(t, err)
	t.Cleanup(func() { _ = key.Delete() })
	aead, err := key.NewGCM()
	require.NoError(t, err)

	// Positive control: the same Config without the option joins A's login.
	plain := freshConfig(t)
	plain.RequireFreshLogin = false
	b, err := Configure(plain)
	require.NoError(t, err)
	require.NoError(t, b.Close())

	for i := 0; i < 2; i++ {
		failed, err := Configure(freshConfig(t))
		require.Nil(t, failed)
		requireAlreadyLoggedIn(t, err)
	}

	// The refusals logged nothing out: A still seals and opens.
	nonce := randomBytes()[:aead.NonceSize()]
	sealed := aead.Seal(nil, nonce, []byte("healthy"), nil)
	opened, err := aead.Open(nil, nonce, sealed, nil)
	require.NoError(t, err)
	assert.Equal(t, []byte("healthy"), opened)
}

// TestRequireFreshLoginNeedsLogin: the option is refused with LoginNotSupported before anything
// is loaded. The module path doesn't exist, so a Configure that got as far as loading it would
// fail with a different error, which is the positive control.
func TestRequireFreshLoginNeedsLogin(t *testing.T) {
	cfg := &Config{Path: "/nonexistent/module.so", TokenLabel: "x", LoginNotSupported: true}
	_, err := Configure(cfg)
	require.ErrorContains(t, err, "failed to create module context")

	cfg.RequireFreshLogin = true
	_, err = Configure(cfg)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "failed to create module context", "must fail before the module loads")
	assert.Contains(t, err.Error(), "RequireFreshLogin")
}

// TestRequireFreshLoginConcurrentCandidates: of eight fresh logins started together on a token,
// exactly one wins and the rest are refused with CKR_USER_ALREADY_LOGGED_IN.
func TestRequireFreshLoginConcurrentCandidates(t *testing.T) {
	cfg := freshConfig(t)
	type result struct {
		c   *Context
		err error
	}
	results := make(chan result, 8)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := *cfg
			<-start
			c, err := Configure(&local)
			results <- result{c, err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	var winner *Context
	wins := 0
	for r := range results {
		if r.err == nil {
			winner = r.c
			wins++
			continue
		}
		requireAlreadyLoggedIn(t, r.err)
	}
	require.Equal(t, 1, wins)
	t.Cleanup(func() { _ = winner.Close() })
}

// freshWithBystander logs a Context in with RequireFreshLogin, then adds a second Context on the
// same token that keeps a session open, as KMD's long-lived connections do. SoftHSM logs a token
// out only when its last session closes, or on C_Logout.
func freshWithBystander(t *testing.T) (fresh, bystander *Context) {
	t.Helper()
	fresh, err := Configure(freshConfig(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = fresh.Close() })
	plain := freshConfig(t)
	plain.RequireFreshLogin = false
	bystander, err = Configure(plain)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bystander.Close() })
	return fresh, bystander
}

// TestLogoutAndClose: LogoutAndClose logs the token out, where Close leaves it logged in while
// another Context keeps a session open.
func TestLogoutAndClose(t *testing.T) {
	t.Run("CloseLeavesTheLoginInPlace", func(t *testing.T) {
		fresh, _ := freshWithBystander(t)
		require.NoError(t, fresh.Close())
		next, err := Configure(freshConfig(t))
		require.Nil(t, next)
		requireAlreadyLoggedIn(t, err)
	})
	t.Run("LogsTheTokenOut", func(t *testing.T) {
		fresh, _ := freshWithBystander(t)
		require.NoError(t, fresh.LogoutAndClose())
		next, err := Configure(freshConfig(t))
		require.NoError(t, err)
		require.NoError(t, next.LogoutAndClose())
		// A second call on a closed Context is an error and does nothing else.
		require.Error(t, fresh.LogoutAndClose())
		require.NoError(t, fresh.Close())
	})
	t.Run("OnlyForAFreshLoginContext", func(t *testing.T) {
		ctx, err := Configure(testConfig(t))
		require.NoError(t, err)
		t.Cleanup(func() { _ = ctx.Close() })
		require.Error(t, ctx.LogoutAndClose())
		// The refused call left the Context open and logged in.
		_, err = ctx.FindAllKeys()
		require.NoError(t, err)
		again, err := Configure(freshConfig(t))
		require.Nil(t, again)
		requireAlreadyLoggedIn(t, err)
		require.Error(t, ctx.LogoutAndClose())
	})
}
