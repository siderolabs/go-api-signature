// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

// Package loginurl validates server-supplied login URLs.
package loginurl

import (
	"fmt"
	"net/url"
)

// Validate verifies that rawURL is an http or https URL with a non-empty host
// and returns the normalized URL string.
func Validate(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("invalid login URL %q: %w", rawURL, err)
	}

	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid login URL %q", rawURL)
	}

	return u.String(), nil
}
