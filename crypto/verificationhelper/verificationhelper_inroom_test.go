// Copyright (c) 2026 Moraxyc Xu
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package verificationhelper_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rs/zerolog/log" // zerolog-allow-global-log
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/crypto"
	"maunium.net/go/mautrix/crypto/cryptohelper"
	"maunium.net/go/mautrix/crypto/verificationhelper"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
	"maunium.net/go/mautrix/mockserver"
)

const inRoomRoomID = id.RoomID("!dm:example.org")

type inRoomPeer struct {
	client    *mautrix.Client
	mach      *crypto.OlmMachine
	callbacks *allVerificationCallbacks
	helper    *verificationhelper.VerificationHelper
}

type inRoomTest struct {
	ts         *mockserver.MockServer
	alice, bob *inRoomPeer
	delivered  int
}

func newInRoomTest(t *testing.T, ctx context.Context, encrypted bool) *inRoomTest {
	t.Helper()
	ts, aliceClient, bobClient, _, _, aliceMach, bobMach := initServerAndLoginAliceBob(t, ctx)
	rt := &inRoomTest{
		ts:    ts,
		alice: &inRoomPeer{client: aliceClient, mach: aliceMach},
		bob:   &inRoomPeer{client: bobClient, mach: bobMach},
	}
	for _, peer := range rt.peers() {
		peer.callbacks = newAllVerificationCallbacks()
		peer.helper = verificationhelper.NewVerificationHelper(peer.client, peer.mach, nil, peer.callbacks, true, true, true)
		require.NoError(t, peer.helper.Init(ctx))
		for _, userID := range []id.UserID{aliceUserID, bobUserID} {
			require.NoError(t, peer.client.StateStore.SetMembership(ctx, inRoomRoomID, userID, event.MembershipJoin))
		}
		if encrypted {
			require.NoError(t, peer.client.StateStore.SetEncryptionEvent(ctx, inRoomRoomID, &event.EncryptionEventContent{Algorithm: id.AlgorithmMegolmV1}))
		}
		_, _, err := peer.mach.GenerateAndUploadCrossSigningKeys(ctx, nil, "")
		require.NoError(t, err)
		require.NoError(t, peer.mach.SignOwnMasterKey(ctx))
	}
	_, err := aliceMach.FetchKeys(ctx, []id.UserID{bobUserID}, true)
	require.NoError(t, err)
	_, err = bobMach.FetchKeys(ctx, []id.UserID{aliceUserID}, true)
	require.NoError(t, err)
	return rt
}

func (rt *inRoomTest) peers() []*inRoomPeer {
	return []*inRoomPeer{rt.alice, rt.bob}
}

// deliver syncs new room events to both users, including the sender, until
// neither of them responds with more events.
func (rt *inRoomTest) deliver(t *testing.T, ctx context.Context) {
	t.Helper()
	for ; rt.delivered < len(rt.ts.RoomEvents); rt.delivered++ {
		sent := rt.ts.RoomEvents[rt.delivered]
		for _, peer := range rt.peers() {
			inbox := rt.ts.DeviceInbox[peer.client.UserID][peer.client.DeviceID]
			for i := range inbox {
				peer.mach.HandleToDeviceEvent(ctx, &inbox[i])
			}
			if len(inbox) > 0 {
				rt.ts.DeviceInbox[peer.client.UserID][peer.client.DeviceID] = nil
			}
			evt := *sent
			evt.Content = event.Content{VeryRaw: sent.Content.VeryRaw}
			require.NoError(t, evt.Content.ParseRaw(evt.Type))
			received := &evt
			if evt.Type == event.EventEncrypted {
				var err error
				received, err = peer.client.Crypto.Decrypt(ctx, &evt)
				require.NoError(t, err)
			}
			peer.client.Syncer.(mautrix.DispatchableSyncer).Dispatch(ctx, received)
		}
	}
}

func forEachRoomEncryption(t *testing.T, fn func(t *testing.T, encrypted bool)) {
	for _, encrypted := range []bool{false, true} {
		t.Run(fmt.Sprintf("encrypted=%t", encrypted), func(t *testing.T) { fn(t, encrypted) })
	}
}

func TestInRoomVerification_Request(t *testing.T) {
	forEachRoomEncryption(t, func(t *testing.T, encrypted bool) {
		ctx := log.Logger.WithContext(context.TODO())
		rt := newInRoomTest(t, ctx, encrypted)

		txnID, err := rt.alice.helper.StartInRoomVerification(ctx, inRoomRoomID, bobUserID)
		require.NoError(t, err)
		rt.deliver(t, ctx)

		assert.Equal(t, encrypted, rt.ts.RoomEvents[0].Type == event.EventEncrypted)
		assert.Equal(t, []id.VerificationTransactionID{txnID}, rt.bob.callbacks.GetRequestedVerifications()[aliceUserID])
		assert.Empty(t, rt.alice.callbacks.GetRequestedVerifications())
	})
}

// startInRoom sends a request from alice to bob and has bob accept it.
func (rt *inRoomTest) startInRoom(t *testing.T, ctx context.Context) id.VerificationTransactionID {
	t.Helper()
	txnID, err := rt.alice.helper.StartInRoomVerification(ctx, inRoomRoomID, bobUserID)
	require.NoError(t, err)
	rt.deliver(t, ctx)
	require.NoError(t, rt.bob.helper.AcceptVerification(ctx, txnID))
	rt.deliver(t, ctx)
	return txnID
}

func TestInRoomVerification_Ready(t *testing.T) {
	forEachRoomEncryption(t, func(t *testing.T, encrypted bool) {
		ctx := log.Logger.WithContext(context.TODO())
		rt := newInRoomTest(t, ctx, encrypted)
		txnID := rt.startInRoom(t, ctx)
		assert.Equal(t, []id.VerificationTransactionID{txnID}, rt.alice.callbacks.GetVerificationsReadyTransactions())
	})
}

func TestInRoomVerification_Cancel(t *testing.T) {
	forEachRoomEncryption(t, func(t *testing.T, encrypted bool) {
		ctx := log.Logger.WithContext(context.TODO())
		rt := newInRoomTest(t, ctx, encrypted)
		txnID := rt.startInRoom(t, ctx)
		require.NoError(t, rt.bob.helper.CancelVerification(ctx, txnID, event.VerificationCancelCodeUser, "Changed my mind"))
		rt.deliver(t, ctx)
		cancellation := rt.alice.callbacks.GetVerificationCancellation(txnID)
		require.NotNil(t, cancellation)
		assert.Equal(t, event.VerificationCancelCodeUser, cancellation.Code)
	})
}

func (rt *inRoomTest) assertDoneAndTrusted(t *testing.T, ctx context.Context, txnID id.VerificationTransactionID) {
	t.Helper()
	assert.True(t, rt.alice.callbacks.IsVerificationDone(txnID))
	assert.True(t, rt.bob.callbacks.IsVerificationDone(txnID))
	trusted, err := rt.alice.mach.IsUserTrusted(ctx, bobUserID)
	require.NoError(t, err)
	assert.True(t, trusted, "alice should trust bob")
	trusted, err = rt.bob.mach.IsUserTrusted(ctx, aliceUserID)
	require.NoError(t, err)
	assert.True(t, trusted, "bob should trust alice")
}

func TestInRoomVerification_SAS(t *testing.T) {
	forEachRoomEncryption(t, func(t *testing.T, encrypted bool) {
		for _, aliceStarts := range []bool{true, false} {
			for _, aliceConfirmsFirst := range []bool{true, false} {
				t.Run(fmt.Sprintf("aliceStarts=%t aliceConfirmsFirst=%t", aliceStarts, aliceConfirmsFirst), func(t *testing.T) {
					ctx := log.Logger.WithContext(context.TODO())
					rt := newInRoomTest(t, ctx, encrypted)
					txnID := rt.startInRoom(t, ctx)

					starter := rt.bob
					if aliceStarts {
						starter = rt.alice
					}
					require.NoError(t, starter.helper.StartSAS(ctx, txnID))
					rt.deliver(t, ctx)

					aliceEmojis, _ := rt.alice.callbacks.GetEmojisAndDescriptionsShown(txnID)
					bobEmojis, _ := rt.bob.callbacks.GetEmojisAndDescriptionsShown(txnID)
					require.Len(t, aliceEmojis, 7)
					require.Equal(t, aliceEmojis, bobEmojis)

					first, second := rt.bob, rt.alice
					if aliceConfirmsFirst {
						first, second = rt.alice, rt.bob
					}
					require.NoError(t, first.helper.ConfirmSAS(ctx, txnID))
					rt.deliver(t, ctx)
					require.NoError(t, second.helper.ConfirmSAS(ctx, txnID))
					rt.deliver(t, ctx)
					rt.assertDoneAndTrusted(t, ctx, txnID)
				})
			}
		}
	})
}

func TestInRoomVerification_QR(t *testing.T) {
	forEachRoomEncryption(t, func(t *testing.T, encrypted bool) {
		for _, aliceScans := range []bool{true, false} {
			t.Run(fmt.Sprintf("aliceScans=%t", aliceScans), func(t *testing.T) {
				ctx := log.Logger.WithContext(context.TODO())
				rt := newInRoomTest(t, ctx, encrypted)
				txnID := rt.startInRoom(t, ctx)

				shower, scanner := rt.alice, rt.bob
				if aliceScans {
					shower, scanner = rt.bob, rt.alice
				}
				qrCode := shower.callbacks.GetQRCodeShown(txnID)
				require.NotNil(t, qrCode)
				require.NoError(t, scanner.helper.HandleScannedQRData(ctx, qrCode.Bytes()))
				rt.deliver(t, ctx)
				require.True(t, shower.callbacks.WasOurQRCodeScanned(txnID))
				require.NoError(t, shower.helper.ConfirmQRCodeScanned(ctx, txnID))
				rt.deliver(t, ctx)
				rt.assertDoneAndTrusted(t, ctx, txnID)
			})
		}
	})
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (fn roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

type cancelCallbacks struct {
	*allVerificationCallbacks
	cancelled chan event.VerificationCancelCode
}

func (c *cancelCallbacks) VerificationCancelled(_ context.Context, _ id.VerificationTransactionID, code event.VerificationCancelCode, _ string) {
	c.cancelled <- code
}

func TestInRoomVerification_Timeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := log.Logger.WithContext(t.Context())
		client, err := mautrix.NewClient("https://example.org", aliceUserID, "token")
		require.NoError(t, err)
		client.DeviceID = sendingDeviceID
		client.StateStore = mautrix.NewMemoryStateStore()
		// A real server would do network IO, which stops synctest's clock.
		client.Client = &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader("{\"event_id\":\"$request\"}")),
				Request:    req,
			}, nil
		})}
		cryptoStore := crypto.NewMemoryStore(nil)
		cryptoHelper, err := cryptohelper.NewCryptoHelper(client, []byte("test"), cryptoStore)
		require.NoError(t, err)
		client.Crypto = cryptoHelper
		callbacks := &cancelCallbacks{newAllVerificationCallbacks(), make(chan event.VerificationCancelCode, 1)}
		helper := verificationhelper.NewVerificationHelper(client, nil, nil, callbacks, true, true, true)
		require.NoError(t, helper.Init(ctx))

		start := time.Now()
		_, err = helper.StartInRoomVerification(ctx, inRoomRoomID, bobUserID)
		require.NoError(t, err)
		assert.Equal(t, event.VerificationCancelCodeTimeout, <-callbacks.cancelled)
		assert.Equal(t, 10*time.Minute, time.Since(start))
	})
}
