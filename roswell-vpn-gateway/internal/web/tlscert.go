// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import "crypto/tls"

// PickCertificate chooses the web server's certificate for a browser
// (D346): the ML-DSA one when there is one and the browser offers an
// ML-DSA scheme its key can sign with, in TLS 1.3 (ClientHelloInfo's
// SupportsCertificate decides, from the browser's signature_algorithms
// and version); the classical one otherwise, so that no browser is locked
// out. crypto/tls's own choice among several Certificates is not used: a
// browser that fits none would get the first.
func PickCertificate(classical, mldsa *tls.Certificate) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if mldsa != nil && hello.SupportsCertificate(mldsa) == nil {
			return mldsa, nil
		}
		return classical, nil
	}
}
