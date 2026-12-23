// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package event_test

import (
	"encoding/json/v2"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"maunium.net/go/mautrix/event"
)

func TestEvent_GetStickyDuration(t *testing.T) {
	tests := []struct {
		name string
		data string
		want time.Duration
	}{
		{"None", `{}`, 0},
		{"Stable", `{"sticky":{"duration_ms":60000}}`, time.Minute},
		{"Unstable", `{"msc4354_sticky":{"duration_ms":60000}}`, time.Minute},
		{"StableWins", `{"sticky":{"duration_ms":60000},"msc4354_sticky":{"duration_ms":120000}}`, time.Minute},
		{"Capped", `{"sticky":{"duration_ms":7200000}}`, time.Hour},
		{"Negative", `{"sticky":{"duration_ms":-1}}`, 0},
		{"NotObject", `{"sticky":5}`, 0},
		{"BadDuration", `{"sticky":{"duration_ms":"soon"}}`, 0},
		{"UnstableNotObject", `{"msc4354_sticky":[]}`, 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var evt event.Event
			require.NoError(t, json.Unmarshal([]byte(test.data), &evt))
			assert.Equal(t, test.want, evt.GetStickyDuration())
			assert.Empty(t, evt.Unknown)
		})
	}
}

func TestUnsigned_StickyDurationRoundTrip(t *testing.T) {
	for _, data := range []string{`{"sticky_duration_remaining_ms":1000}`, `{"msc4354_sticky_duration_ttl_ms":1000}`} {
		var unsigned event.Unsigned
		require.NoError(t, json.Unmarshal([]byte(data), &unsigned))
		assert.False(t, unsigned.IsEmpty())
		out, err := json.Marshal(&unsigned)
		require.NoError(t, err)
		assert.JSONEq(t, data, string(out))
	}
}
