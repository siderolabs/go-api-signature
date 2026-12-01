// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package interceptor_test

import (
	"context"
	"io"
	"net"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/interop/grpc_testing"

	authpb "github.com/siderolabs/go-api-signature/api/auth"
	"github.com/siderolabs/go-api-signature/pkg/client/interceptor"
	pgpclient "github.com/siderolabs/go-api-signature/pkg/pgp/client"
	"github.com/siderolabs/go-api-signature/pkg/serviceaccount"
)

type fakeAuthServer struct {
	authpb.UnimplementedAuthServiceServer

	loginURL string
}

func (s *fakeAuthServer) RegisterPublicKey(context.Context, *authpb.RegisterPublicKeyRequest) (*authpb.RegisterPublicKeyResponse, error) {
	return &authpb.RegisterPublicKeyResponse{
		LoginUrl: s.loginURL,
	}, nil
}

func TestRenewUserKeyRejectsInvalidLoginURL(t *testing.T) {
	t.Setenv("BROWSER", "echo")

	for _, envVar := range []string{serviceaccount.SideroServiceAccountKeyEnvVar, serviceaccount.OmniServiceAccountKeyEnvVar} {
		t.Setenv(envVar, "")
		require.NoError(t, os.Unsetenv(envVar))
	}

	lis, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { lis.Close() }) //nolint:errcheck

	srv := grpc.NewServer()
	authpb.RegisterAuthServiceServer(srv, &fakeAuthServer{
		loginURL: "file:///etc/hosts",
	})

	go func() { srv.Serve(lis) }() //nolint:errcheck

	t.Cleanup(srv.Stop)

	keysDir := t.TempDir()
	keyProvider := pgpclient.NewKeyProviderWithFallback("test", keysDir, "", true)

	clientInterceptor := interceptor.New(interceptor.Options{
		UserKeyProvider: keyProvider,
		ContextName:     "ctx",
		Identity:        "user@example.com",
		ClientName:      "test-client",
		InfoWriter:      io.Discard,
	})

	conn, err := grpc.NewClient(
		lis.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithUnaryInterceptor(clientInterceptor.Unary()),
	)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() }) //nolint:errcheck

	_, err = grpc_testing.NewTestServiceClient(conn).UnaryCall(t.Context(), &grpc_testing.SimpleRequest{})
	require.ErrorContains(t, err, "invalid login URL")

	entries, err := os.ReadDir(keysDir)
	require.NoError(t, err)
	assert.Empty(t, entries)
}
