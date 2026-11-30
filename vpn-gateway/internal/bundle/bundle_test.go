// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package bundle

import (
	"bytes"
	"errors"
	"testing"
)

func TestBundle(t *testing.T) {
	in := Payload{UUID: "6a3f3c69-7b58-4281-91e5-21804272c91e", Hostname: "gw", Config: []byte("schema_version: 2\n"), ConfigRevision: 7,
		Accounts: []byte(`[]`), PKI: map[string][]byte{"store/x509/a.pem": []byte("A")}, ClusterCACert: []byte("cert"), ClusterCAKey: []byte("key")}
	pass := "correct horse battery"
	file, err := Seal(in, pass)
	if err != nil {
		t.Fatal(err)
	}
	// Nothing of the content is readable in the file.
	for _, secret := range []string{in.UUID, "schema_version", "store/x509"} {
		if bytes.Contains(file, []byte(secret)) {
			t.Errorf("%q is readable in the file", secret)
		}
	}
	out, err := Open(file, pass)
	if err != nil || out.UUID != in.UUID || out.ConfigRevision != 7 || string(out.PKI["store/x509/a.pem"]) != "A" || string(out.ClusterCAKey) != "key" {
		t.Fatalf("%+v %v", out, err)
	}
	// Two files of the same content are not the same bytes.
	if again, _ := Seal(in, pass); bytes.Equal(again, file) {
		t.Error("the same salt and nonce twice")
	}
	if _, err := Open(file, "correct horse batterx"); !errors.Is(err, ErrOpen) {
		t.Errorf("a wrong passphrase: %v", err)
	}
	// A file changed anywhere does not open: in its content, or in the
	// line that says how the key is made.
	for _, at := range []int{len(file) - 1, len(file) / 2, len(magic) + 20} {
		bad := append([]byte(nil), file...)
		bad[at] ^= 1
		if _, err := Open(bad, pass); err == nil {
			t.Errorf("a file changed at %d opened", at)
		}
	}
	if _, err := Open([]byte("schema_version: 2\n"), pass); err == nil {
		t.Error("a file that is no bundle opened")
	}
	if _, err := Seal(in, "short"); err == nil {
		t.Error("a short passphrase was taken")
	}
}
