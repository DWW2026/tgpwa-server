// SPDX-License-Identifier: AGPL-3.0-only

package sshx

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestNormalizeArch(t *testing.T) {
	cases := map[string]string{"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
	for raw, want := range cases {
		got, err := NormalizeArch(raw)
		if err != nil || got != want {
			t.Fatalf("NormalizeArch(%q)=%q,%v", raw, got, err)
		}
	}
	if _, err := NormalizeArch("riscv64"); err == nil {
		t.Fatal("ожидалась ошибка для riscv64")
	}
}

func TestQuote(t *testing.T) {
	if got := Quote("simple"); got != "'simple'" {
		t.Fatalf("Quote simple=%q", got)
	}
	if got := Quote("a'b"); got != `'a'\''b'` {
		t.Fatalf("Quote quote=%q", got)
	}
}

func TestFingerprint(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	fp := Fingerprint(key)
	if !strings.HasPrefix(fp, "SHA256:") || len(fp) <= len("SHA256:") {
		t.Fatalf("fingerprint=%q", fp)
	}
}
