package appservice

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTransactionFallbackKeys(t *testing.T) {
	for _, prefix := range []string{"", "org.matrix.msc3202."} {
		t.Run(prefix+"device_unused_fallback_key_types", func(t *testing.T) {
			as := Create()
			as.Registration = &Registration{}
			var txn Transaction
			body := fmt.Sprintf(`{
				"%[1]sdevice_one_time_keys_count":{"@bob:example.org":{"A":{"signed_curve25519":42},"B":{}}},
				"%[1]sdevice_unused_fallback_key_types":{"@bob:example.org":{"A":[],"B":["signed_curve25519"]}}
			}`, prefix)
			require.NoError(t, json.Unmarshal([]byte(body), &txn))
			as.handleTransaction(t.Context(), "txn", &txn)
			require.Len(t, as.OTKCounts, 2)
			for range 2 {
				count := <-as.OTKCounts
				assert.Equal(t, "@bob:example.org", count.UserID.String())
				switch count.DeviceID {
				case "A":
					assert.Equal(t, 42, count.SignedCurve25519)
					require.NotNil(t, count.UnusedFallbackKeyTypes)
					assert.Empty(t, *count.UnusedFallbackKeyTypes)
				case "B":
					assert.Equal(t, 0, count.SignedCurve25519)
					require.NotNil(t, count.UnusedFallbackKeyTypes)
					require.Len(t, *count.UnusedFallbackKeyTypes, 1)
					assert.Equal(t, "signed_curve25519", string((*count.UnusedFallbackKeyTypes)[0]))
				default:
					t.Fatalf("unexpected device %s", count.DeviceID)
				}
			}
		})
	}
}

func TestClient_UnixSocket(t *testing.T) {

	tmpDir := t.TempDir()
	socket := path.Join(tmpDir, "socket")

	l, err := net.Listen("unix", socket)
	assert.NoError(t, err)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, `
{
  "device_id": "ABC1234",
  "user_id": "@joe:example.org"
}`)
	}))

	ts.Listener.Close()
	ts.Listener = l
	ts.Start()
	defer ts.Close()
	as := Create()
	as.Registration = &Registration{}
	err = as.SetHomeserverURL(fmt.Sprintf("unix://%s", socket))
	assert.NoError(t, err)
	client := as.Client("user1")
	resp, err := client.Whoami(context.Background())
	assert.NoError(t, err)
	assert.Equal(t, "@joe:example.org", string(resp.UserID))
}
