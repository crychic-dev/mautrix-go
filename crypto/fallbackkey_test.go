// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package crypto

import (
	"context"
	"encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto/olm"
	"maunium.net/go/mautrix/crypto/signatures"
	"maunium.net/go/mautrix/id"
)

// keyUploadServer records the key uploads that carry keys, and answers with
// enough one-time keys that no new ones are needed.
type keyUploadServer struct {
	lock     sync.Mutex
	requests int
	uploads  []mautrix.ReqUploadKeys
	fail     bool
}

func (s *keyUploadServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/_matrix/client/v3/keys/upload" {
		http.NotFound(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var req mautrix.ReqUploadKeys
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	s.requests++
	if s.fail {
		http.Error(w, `{"errcode":"M_UNKNOWN","error":"failed"}`, http.StatusInternalServerError)
		return
	}
	if req.DeviceKeys != nil || len(req.OneTimeKeys) > 0 || len(req.FallbackKeys) > 0 {
		s.uploads = append(s.uploads, req)
	}
	_, _ = w.Write([]byte(`{"one_time_key_counts":{"signed_curve25519":50}}`))
}

func (s *keyUploadServer) take() []mautrix.ReqUploadKeys {
	s.lock.Lock()
	defer s.lock.Unlock()
	out := s.uploads
	s.uploads = nil
	return out
}

func newFallbackKeyMachine(t *testing.T) (*OlmMachine, *keyUploadServer) {
	srv := &keyUploadServer{}
	httpSrv := httptest.NewServer(srv)
	t.Cleanup(httpSrv.Close)
	client, err := mautrix.NewClient(httpSrv.URL, "@bob:example.org", "token")
	require.NoError(t, err)
	client.DeviceID = "BOBDEVICE"
	mach := NewOlmMachine(client, nil, NewMemoryStore(nil), mockStateStore{})
	require.NoError(t, mach.Load(context.Background()))
	t.Cleanup(mach.Destroy)
	// Device keys are already on the server.
	mach.account.Shared = true
	return mach, srv
}

var fullOTKs = &mautrix.OTKCount{SignedCurve25519: 50}

func onlyFallbackKey(t *testing.T, mach *OlmMachine, upload mautrix.ReqUploadKeys) (id.KeyID, id.Curve25519) {
	t.Helper()
	require.Len(t, upload.FallbackKeys, 1)
	for keyID, key := range upload.FallbackKeys {
		algorithm, _ := keyID.Parse()
		assert.Equal(t, id.KeyAlgorithmSignedCurve25519, algorithm)
		require.NotNil(t, key.Fallback)
		assert.True(t, *key.Fallback)
		ok, err := signatures.VerifySignatureJSON(&key, mach.Client.UserID, mach.Client.DeviceID.String(), mach.account.SigningKey())
		require.NoError(t, err)
		assert.True(t, ok, "fallback key signature must verify with fallback: true included")
		return keyID, key.Key
	}
	panic("unreachable")
}

// startSessionWith makes a pre-key message for mach's account using key, the
// way a device that claimed key would.
func startSessionWith(t *testing.T, mach *OlmMachine, key id.Curve25519) string {
	t.Helper()
	alice, err := olm.NewAccount()
	require.NoError(t, err)
	sess, err := alice.NewOutboundSession(mach.account.IdentityKey(), key)
	require.NoError(t, err)
	msgType, ciphertext, err := sess.Encrypt([]byte("hello"))
	require.NoError(t, err)
	require.Equal(t, id.OlmMsgTypePreKey, msgType)
	return string(ciphertext)
}

type observedOTKCheck struct {
	olm.Account
	checked chan struct{}
}

func (a observedOTKCheck) MaxNumberOfOneTimeKeys() uint {
	select {
	case a.checked <- struct{}{}:
	default:
	}
	return a.Account.MaxNumberOfOneTimeKeys()
}

func TestFallbackDuringOTKRepair(t *testing.T) {
	mach, srv := newFallbackKeyMachine(t)
	mach.repairingOTKs.Store(true)
	mach.otkUploadLock.Lock()
	done := make(chan struct{})
	go func() {
		mach.HandleOTKCountsAndFallbackKeys(t.Context(), fullOTKs, []id.KeyAlgorithm{})
		close(done)
	}()
	select {
	case <-done:
		t.Error("fallback update returned before repair finished")
	case <-time.After(50 * time.Millisecond):
	}
	mach.repairingOTKs.Store(false)
	mach.otkUploadLock.Unlock()
	select {
	case <-done:
		uploads := srv.take()
		require.Len(t, uploads, 1)
		onlyFallbackKey(t, mach, uploads[0])
	case <-time.After(2 * time.Second):
		t.Fatal("fallback update stalled after repair")
	}
}

func TestFallbackDelayedUpdate(t *testing.T) {
	mach, srv := newFallbackKeyMachine(t)
	// Both updates were observed before the first upload.
	start := time.Now()
	for range 2 {
		require.NoError(t, mach.shareKeys(t.Context(), 50, true, start))
	}
	require.Len(t, srv.take(), 1)
	require.NoError(t, mach.shareKeys(t.Context(), 50, true, time.Now()))
	require.Len(t, srv.take(), 1)
}

func TestFallbackKeyConcurrentUpdates(t *testing.T) {
	ctx := context.Background()
	mach, srv := newFallbackKeyMachine(t)
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	_, key := onlyFallbackKey(t, mach, srv.take()[0])
	claimed := startSessionWith(t, mach, key)
	checked := make(chan struct{}, 2)
	mach.account.Internal = observedOTKCheck{mach.account.Internal, checked}
	mach.otkUploadLock.Lock()
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
		})
	}
	for range 2 {
		select {
		case <-checked:
		case <-time.After(5 * time.Second):
			mach.otkUploadLock.Unlock()
			wg.Wait()
			t.Fatal("updates did not reach the OTK check")
		}
	}
	mach.otkUploadLock.Unlock()
	wg.Wait()
	require.Len(t, srv.take(), 1)
	_, err := mach.account.Internal.NewInboundSession(claimed)
	require.NoError(t, err)
}

func TestFallbackKeyConcurrentDecrypt(t *testing.T) {
	ctx := context.Background()
	mach, srv := newFallbackKeyMachine(t)
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	_, key := onlyFallbackKey(t, mach, srv.take()[0])
	alice, err := olm.NewAccount()
	require.NoError(t, err)
	_, sender, err := alice.IdentityKeys()
	require.NoError(t, err)
	sess, err := alice.NewOutboundSession(mach.account.IdentityKey(), key)
	require.NoError(t, err)
	kind, msg, err := sess.Encrypt([]byte("hello"))
	require.NoError(t, err)
	var wg sync.WaitGroup
	wg.Go(func() {
		mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	})
	plaintext, err := mach.tryDecryptOlmCiphertext(ctx, "@alice:example.org", sender, kind, string(msg))
	wg.Wait()
	require.NoError(t, err)
	require.Equal(t, "hello", string(plaintext))
	require.Len(t, srv.take(), 1)
}

func TestFallbackKeyUploadedWhenServerHasNone(t *testing.T) {
	ctx := context.Background()
	mach, srv := newFallbackKeyMachine(t)

	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	uploads := srv.take()
	require.Len(t, uploads, 1)
	assert.Empty(t, uploads[0].OneTimeKeys)
	assert.Nil(t, uploads[0].DeviceKeys)
	onlyFallbackKey(t, mach, uploads[0])

	unpublished, err := mach.account.Internal.FallbackKeyUnpublished()
	require.NoError(t, err)
	assert.Empty(t, unpublished, "uploaded fallback key must be marked as published")
}

func TestFallbackKeyLeftAloneWhenUnusedOrUnknown(t *testing.T) {
	ctx := context.Background()
	mach, srv := newFallbackKeyMachine(t)

	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{id.KeyAlgorithmSignedCurve25519})
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, nil)
	mach.HandleOTKCounts(ctx, fullOTKs)
	assert.Empty(t, srv.take())
}

type failFirstAccountSave struct {
	Store
	attempts int
}

func (s *failFirstAccountSave) PutAccount(ctx context.Context, account *OlmAccount) error {
	s.attempts++
	if s.attempts == 1 {
		return io.ErrShortWrite
	}
	return s.Store.PutAccount(ctx, account)
}

func TestForgetOldFallbackKeyRetriesSave(t *testing.T) {
	ctx := context.Background()
	mach, srv := newFallbackKeyMachine(t)
	for range 2 {
		mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
		require.Len(t, srv.take(), 1)
	}
	store := &failFirstAccountSave{Store: mach.CryptoStore}
	mach.CryptoStore = store
	mach.oldFallbackKeySince = time.Now().Add(-oldFallbackKeyLifetime)
	for _, attempts := range []int{1, 2, 2} {
		mach.HandleOTKCounts(ctx, fullOTKs)
		require.Equal(t, attempts, store.attempts)
	}
	assert.Empty(t, srv.take())
}

func TestFallbackKeyReplacedAfterUse(t *testing.T) {
	ctx := context.Background()
	mach, srv := newFallbackKeyMachine(t)

	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	uploads := srv.take()
	require.Len(t, uploads, 1)
	firstID, firstKey := onlyFallbackKey(t, mach, uploads[0])
	claimedFirst := startSessionWith(t, mach, firstKey)

	// The server still has the key unused: nothing to do.
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{id.KeyAlgorithmSignedCurve25519})
	assert.Empty(t, srv.take())

	// Another device claimed it: replace it.
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	uploads = srv.take()
	require.Len(t, uploads, 1)
	secondID, secondKey := onlyFallbackKey(t, mach, uploads[0])
	assert.NotEqual(t, firstID, secondID)
	assert.NotEqual(t, firstKey, secondKey)

	// The replaced key still works for a session started just before.
	_, err := mach.account.Internal.NewInboundSession(claimedFirst)
	assert.NoError(t, err, "previous fallback key must stay usable for a while")

	// Once its lifetime has passed, the next sync forgets it.
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{id.KeyAlgorithmSignedCurve25519})
	_, err = mach.account.Internal.NewInboundSession(claimedFirst)
	assert.NoError(t, err, "previous fallback key must not be forgotten before its lifetime")
	mach.oldFallbackKeySince = time.Now().Add(-oldFallbackKeyLifetime)
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{id.KeyAlgorithmSignedCurve25519})
	_, err = mach.account.Internal.NewInboundSession(claimedFirst)
	assert.Error(t, err, "previous fallback key must be forgotten after its lifetime")

	// The current one is kept.
	_, err = mach.account.Internal.NewInboundSession(startSessionWith(t, mach, secondKey))
	assert.NoError(t, err)
	assert.Empty(t, srv.take())

	// The forgotten key stays forgotten in the stored account.
	stored, err := mach.CryptoStore.GetAccount(ctx)
	require.NoError(t, err)
	_, err = stored.Internal.NewInboundSession(claimedFirst)
	assert.Error(t, err)
}

func TestPendingReplacementKeepsPublishedFallbackKey(t *testing.T) {
	ctx := t.Context()
	mach, srv := newFallbackKeyMachine(t)
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	_, key := onlyFallbackKey(t, mach, srv.take()[0])
	claimed := startSessionWith(t, mach, key)

	mach.lastOTKUpload = time.Time{} // Fail the replacement, not the count check.
	srv.fail = true
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	pending, err := mach.account.Internal.FallbackKeyUnpublished()
	require.NoError(t, err)
	require.Len(t, pending, 1)
	mach.oldFallbackKeySince = time.Now().Add(-2 * oldFallbackKeyLifetime)
	mach.HandleOTKCounts(ctx, fullOTKs)
	_, err = mach.account.Internal.NewInboundSession(claimed)
	require.NoError(t, err)
}

func TestFallbackMixedRetry(t *testing.T) {
	mach, srv := newFallbackKeyMachine(t)
	srv.fail = true
	mach.HandleOTKCountsAndFallbackKeys(t.Context(), &mautrix.OTKCount{}, []id.KeyAlgorithm{})
	pending, err := mach.account.Internal.OneTimeKeys()
	require.NoError(t, err)
	require.Len(t, pending, 50)
	srv.fail = false
	mach.HandleOTKCountsAndFallbackKeys(t.Context(), &mautrix.OTKCount{}, []id.KeyAlgorithm{})
	uploads := srv.take()
	require.Len(t, uploads, 1)
	require.Len(t, uploads[0].FallbackKeys, 1)
	require.Len(t, uploads[0].OneTimeKeys, len(pending))
	for keyID, key := range pending {
		require.Equal(t, key, uploads[0].OneTimeKeys[id.NewKeyID(id.KeyAlgorithmSignedCurve25519, keyID)].Key)
	}
}

func TestFallbackKeyRetriedAfterFailedUpload(t *testing.T) {
	ctx := context.Background()
	mach, srv := newFallbackKeyMachine(t)

	srv.fail = true
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	srv.fail = false
	unpublished, err := mach.account.Internal.FallbackKeyUnpublished()
	require.NoError(t, err)
	require.Len(t, unpublished, 1, "failed upload must leave the key unpublished")
	var pending id.Curve25519
	for _, key := range unpublished {
		pending = key
	}

	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	uploads := srv.take()
	require.Len(t, uploads, 1)
	_, key := onlyFallbackKey(t, mach, uploads[0])
	assert.Equal(t, pending, key, "the pending key is sent again instead of a new one")
}

func TestShareKeysSendsUnpublishedFallbackKey(t *testing.T) {
	ctx := context.Background()
	mach, srv := newFallbackKeyMachine(t)

	require.NoError(t, mach.account.Internal.GenFallbackKey())
	require.NoError(t, mach.ShareKeys(ctx, 50))
	uploads := srv.take()
	require.Len(t, uploads, 1)
	onlyFallbackKey(t, mach, uploads[0])

	// Nothing left to send.
	require.NoError(t, mach.ShareKeys(ctx, 50))
	assert.Empty(t, srv.take())
}

func TestProcessSyncResponseUploadsFallbackKey(t *testing.T) {
	ctx := context.Background()
	mach, srv := newFallbackKeyMachine(t)

	mach.ProcessSyncResponse(ctx, &mautrix.RespSync{DeviceOTKCount: *fullOTKs, FallbackKeys: []id.KeyAlgorithm{}}, "")
	uploads := srv.take()
	require.Len(t, uploads, 1)
	onlyFallbackKey(t, mach, uploads[0])
}

func TestStoredAccountKeepsOldFallbackKeyAfterLoad(t *testing.T) {
	ctx := context.Background()
	mach, srv := newFallbackKeyMachine(t)
	store := getCryptoStores(t)["sql"].(*SQLCryptoStore)
	mach.CryptoStore = store

	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	_, firstKey := onlyFallbackKey(t, mach, srv.take()[0])
	claimedFirst := startSessionWith(t, mach, firstKey)
	mach.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{})
	require.Len(t, srv.take(), 1)

	mach.Destroy()
	store.Account = nil
	restarted := NewOlmMachine(mach.Client, nil, mach.CryptoStore, mockStateStore{})
	require.NoError(t, restarted.Load(ctx))
	t.Cleanup(restarted.Destroy)
	restarted.HandleOTKCountsAndFallbackKeys(ctx, fullOTKs, []id.KeyAlgorithm{id.KeyAlgorithmSignedCurve25519})
	_, err := restarted.account.Internal.NewInboundSession(claimedFirst)
	require.NoError(t, err)
	restarted.oldFallbackKeySince = time.Now().Add(-oldFallbackKeyLifetime)
	restarted.HandleOTKCounts(ctx, fullOTKs)
	store.Account = nil
	saved, err := store.GetAccount(ctx)
	require.NoError(t, err)
	_, err = saved.Internal.NewInboundSession(claimedFirst)
	require.Error(t, err)
}
