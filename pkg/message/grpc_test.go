// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package message_test

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"

	authpb "github.com/siderolabs/go-api-signature/api/auth"
	"github.com/siderolabs/go-api-signature/pkg/message"
)

func TestGRPC(t *testing.T) {
	m := message.GRPC{
		Metadata: metadata.Pairs(
			"cluster", "foo",
			"node", "bar",
		),
		Method: "some.method.Name",
	}

	const identity = "test@example.com"

	require.NoError(t, m.Sign(identity, mockSignerVerifier{}))

	assert.NotEmpty(t, m.Metadata.Get(message.PayloadHeaderKey))
	assert.NotEmpty(t, m.Metadata.Get(message.SignatureHeaderKey))
	assert.NotEmpty(t, m.Metadata.Get(message.TimestampHeaderKey))

	signature, err := m.Signature()
	require.NoError(t, err)

	assert.Equal(t, identity, signature.Identity)

	assert.NoError(t, m.VerifySignature(mockSignerVerifier{}))

	for _, tt := range []struct {
		mutator       func(*testing.T, metadata.MD)
		name          string
		expectFailure bool
	}{
		{
			name:          "no changes",
			mutator:       func(*testing.T, metadata.MD) {},
			expectFailure: false,
		},
		{
			name: "important header",
			mutator: func(_ *testing.T, md metadata.MD) {
				md.Set("cluster", "baz")
			},
			expectFailure: true,
		},
		{
			name: "not important header",
			mutator: func(_ *testing.T, md metadata.MD) {
				md.Set("foo", "bar")
			},
			expectFailure: false,
		},
		{
			name: "corrupt signature",
			mutator: func(_ *testing.T, md metadata.MD) {
				signature := md.Get(message.SignatureHeaderKey)[0]
				md.Set(message.SignatureHeaderKey, signature+"0")
			},
			expectFailure: true,
		},
		{
			name: "mutate signed payload",
			mutator: func(t *testing.T, md metadata.MD) {
				payload := md.Get(message.PayloadHeaderKey)[0]

				p, err := message.ParseGRPCPayload([]byte(payload))
				require.NoError(t, err)

				p.Method = "some.other.method.Name"

				marshaled, err := json.Marshal(p)
				require.NoError(t, err)

				md.Set(message.PayloadHeaderKey, string(marshaled))
			},
			expectFailure: true,
		},
		{
			name: "mutate timestamp --",
			mutator: func(_ *testing.T, md metadata.MD) {
				md.Set(message.TimestampHeaderKey, strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10))
			},
			expectFailure: true,
		},
		{
			name: "mutate timestamp ++",
			mutator: func(_ *testing.T, md metadata.MD) {
				md.Set(message.TimestampHeaderKey, strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10))
			},
			expectFailure: true,
		},
		{
			name: "drop signature",
			mutator: func(_ *testing.T, md metadata.MD) {
				md.Delete(message.SignatureHeaderKey)
			},
			expectFailure: true,
		},
		{
			name: "drop payload",
			mutator: func(_ *testing.T, md metadata.MD) {
				md.Delete(message.PayloadHeaderKey)
			},
			expectFailure: true,
		},
		{
			name: "drop timestamp",
			mutator: func(_ *testing.T, md metadata.MD) {
				md.Delete(message.TimestampHeaderKey)
			},
			expectFailure: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			mCopy := m
			mCopy.Metadata = mCopy.Metadata.Copy()

			tt.mutator(t, mCopy.Metadata)

			if tt.expectFailure {
				assert.Error(t, mCopy.VerifySignature(mockSignerVerifier{}))
			} else {
				assert.NoError(t, mCopy.VerifySignature(mockSignerVerifier{}))
			}
		})
	}
}

func TestGRPCMessageSignatures(t *testing.T) {
	t.Parallel()

	t.Run("invalid signature", func(t *testing.T) {
		t.Parallel()

		m := message.NewGRPC(metadata.Pairs("cluster", "foo", "node", "bar"), "some.method.Name")

		_, err := m.Signature()
		require.ErrorIs(t, err, message.ErrInvalidSignature)
	})

	t.Run("no signature", func(t *testing.T) {
		t.Parallel()

		m := message.NewGRPC(metadata.Pairs("cluster", "foo", "node", "bar"), "some.method.Name", message.WithSignatureRequiredCheck(func() (bool, error) {
			return false, nil
		}))

		_, err := m.Signature()
		require.ErrorIs(t, err, message.ErrNotFound)
	})

	t.Run("RegisterPublicKey no signature", func(t *testing.T) {
		t.Parallel()

		m := message.NewGRPC(metadata.Pairs(), authpb.AuthService_ConfirmPublicKey_FullMethodName)

		_, err := m.Signature()
		require.ErrorIs(t, err, message.ErrNotFound)
	})

	t.Run("malformed and oversized headers", func(t *testing.T) {
		t.Parallel()

		for _, tt := range []struct {
			name        string
			header      string
			wantErrPart string
		}{
			{name: "version only", header: "siderov1"},
			{name: "two parts", header: "siderov1 user@example.com"},
			{name: "three parts", header: "siderov1 user@example.com fingerprint"},
			{name: "five parts", header: "siderov1 user@example.com fingerprint Zm9v extra"},
			{name: "unsupported version", header: "siderov2 user@example.com fingerprint Zm9v"},
			{name: "oversized four-part header", header: "siderov1 a b " + strings.Repeat("A", 128<<10), wantErrPart: "exceeds limit"},
		} {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				m := message.NewGRPC(metadata.Pairs(message.SignatureHeaderKey, tt.header), "some.method.Name")

				_, err := m.Signature()
				require.Error(t, err)
				assert.NotContains(t, err.Error(), "siderov2")

				if tt.wantErrPart != "" {
					assert.ErrorContains(t, err, tt.wantErrPart)
				}
			})
		}

		// A valid 4-part header right at the 128 KiB boundary is accepted.
		prefix := "siderov1 a bcde "
		atLimit := prefix + strings.Repeat("AAAA", ((128<<10)-len(prefix))/4)
		m := message.NewGRPC(metadata.Pairs(message.SignatureHeaderKey, atLimit), "some.method.Name")

		sig, err := m.Signature()
		require.NoError(t, err)
		assert.Equal(t, "a", sig.Identity)
	})

	t.Run("fieldSelectors covered header", func(t *testing.T) {
		t.Parallel()

		md := metadata.Pairs("fieldselectors", "spec.value=foo")
		m := message.NewGRPC(md, "some.method.Name")

		require.NoError(t, m.Sign("test@example.com", mockSignerVerifier{}))
		require.NoError(t, m.VerifySignature(mockSignerVerifier{}))

		mutated := message.GRPC{
			Metadata: m.Metadata.Copy(),
			Method:   m.Method,
		}
		mutated.Metadata.Set("fieldselectors", "spec.value=bar")
		require.Error(t, mutated.VerifySignature(mockSignerVerifier{}))
	})
}
