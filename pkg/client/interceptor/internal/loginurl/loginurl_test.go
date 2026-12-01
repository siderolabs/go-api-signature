// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package loginurl_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/siderolabs/go-api-signature/pkg/client/interceptor/internal/loginurl"
)

func TestValidate(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name      string
		rawURL    string
		wantURL   string
		wantError bool
	}{
		{name: "https", rawURL: "https://omni.example.com/login?id=1", wantURL: "https://omni.example.com/login?id=1"},
		{name: "https normalized", rawURL: "https://omni.example.com/a b", wantURL: "https://omni.example.com/a%20b"},
		{name: "http", rawURL: "http://localhost:8080/login", wantURL: "http://localhost:8080/login"},
		{name: "empty", rawURL: "", wantError: true},
		{name: "missing host", rawURL: "https://", wantError: true},
		{name: "file scheme", rawURL: "file:///etc/hosts", wantError: true},
		{name: "smb scheme", rawURL: "smb://203.0.113.7/share/app", wantError: true},
		{name: "local path", rawURL: "/System/Applications/Calculator.app", wantError: true},
		{name: "javascript scheme", rawURL: "javascript:alert(1)", wantError: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := loginurl.Validate(tt.rawURL)
			if tt.wantError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tt.wantURL, got)
			}
		})
	}
}
