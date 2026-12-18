// SPDX-FileCopyrightText: 2026 Mattermost, Inc.
// SPDX-License-Identifier: MIT

package crypto11

import (
	"errors"
	"testing"

	pkcs11 "github.com/eclipse-keypont/pkcs11-go/cryptoki"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sealFailure returns the *SealError Seal panicked with, or fails the test when it panicked with
// anything else or did not panic.
func sealFailure(t *testing.T, aead interface {
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
}, nonce []byte) *SealError {
	t.Helper()
	cause := sealPanic(aead, nonce)
	require.NotNil(t, cause, "Seal did not panic")
	marked, ok := cause.(*SealError)
	require.Truef(t, ok, "Seal panicked with %T (%v), want *SealError", cause, cause)
	return marked
}

// TestSealErrorFromCallback: a native error from the operation itself reaches the recoverer as a
// *SealError that keeps its pkcs11.Error.
func TestSealErrorFromCallback(t *testing.T) {
	cfg := testConfig(t)
	ctx, err := Configure(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ctx.Close() })
	skipIfMechUnsupported(t, ctx, pkcs11.CKM_AES_GCM)

	// Positive control: a key that may encrypt seals without a panic.
	permitted, err := ctx.GenerateSecretKey(randomBytes(), 256, CipherAES)
	require.NoError(t, err)
	t.Cleanup(func() { _ = permitted.Delete() })
	good, err := permitted.NewGCM()
	require.NoError(t, err)
	nonce := randomBytes()[:good.NonceSize()]
	require.NotPanics(t, func() { _ = good.Seal(nil, nonce, []byte("plaintext"), nil) })

	// A key without CKA_ENCRYPT makes C_EncryptInit answer CKR_KEY_FUNCTION_NOT_PERMITTED.
	template, err := NewAttributeSetWithID(randomBytes())
	require.NoError(t, err)
	require.NoError(t, template.Set(pkcs11.CKA_ENCRYPT, false))
	forbidden, err := ctx.GenerateSecretKeyWithAttributes(template, 256, CipherAES)
	require.NoError(t, err)
	t.Cleanup(func() { _ = forbidden.Delete() })
	bad, err := forbidden.NewGCM()
	require.NoError(t, err)

	marked := sealFailure(t, bad, nonce)
	var native pkcs11.Error
	require.True(t, errors.As(marked, &native), "the SealError lost its pkcs11.Error: %v", marked)
	assert.Equal(t, pkcs11.Error(pkcs11.CKR_KEY_FUNCTION_NOT_PERMITTED), native)
	assert.ErrorIs(t, marked, pkcs11.Error(pkcs11.CKR_KEY_FUNCTION_NOT_PERMITTED))
}

// TestSealErrorFromSession: a failure to get a session, here a closed Context, is a *SealError
// too, so a caller that recovers it never sees a bare error from Seal. The nonce-length panic
// stays unmarked: it is a caller bug raised before a session is taken.
func TestSealErrorFromSession(t *testing.T) {
	cfg := testConfig(t)
	ctx, err := Configure(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ctx.Close() })
	skipIfMechUnsupported(t, ctx, pkcs11.CKM_AES_GCM)
	id := randomBytes()
	key, err := ctx.GenerateSecretKey(id, 256, CipherAES)
	require.NoError(t, err)
	// The test closes ctx, so the key is deleted through a Context of its own.
	t.Cleanup(func() { deleteSecretKey(t, id) })
	aead, err := key.NewGCM()
	require.NoError(t, err)
	nonce := randomBytes()[:aead.NonceSize()]

	// Positive control: the same AEAD seals while the Context is open, and a short nonce panics
	// with the bare errGCMNonceLength.
	require.NotPanics(t, func() { _ = aead.Seal(nil, nonce, []byte("plaintext"), nil) })
	assert.Equal(t, errGCMNonceLength, sealPanic(aead, nonce[:3]))

	require.NoError(t, ctx.Close())
	marked := sealFailure(t, aead, nonce)
	assert.Error(t, marked.Unwrap())
	assert.Equal(t, errGCMNonceLength, sealPanic(aead, nonce[:3]), "a nonce-length panic stays unmarked on a closed Context")
}

// TestSealErrorCause: SealError.Unwrap returns its cause, so errors.Is and errors.As reach it.
func TestSealErrorCause(t *testing.T) {
	cause := pkcs11.Error(pkcs11.CKR_DEVICE_ERROR)
	marked := &SealError{Err: cause}
	var native pkcs11.Error
	require.True(t, errors.As(marked, &native))
	require.Equal(t, cause, native)
	require.ErrorIs(t, marked, cause)
	require.Equal(t, cause.Error(), marked.Error())
}
