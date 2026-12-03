// SPDX-License-Identifier: AGPL-3.0-only

package assets

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func TestLoadManifestAndSelect(t *testing.T) {
	manifest := &Manifest{
		Version:         "0.1.0",
		Channel:         "stable",
		ProtocolVersion: 1,
		Files: []File{
			{Name: "tgpwa-server-linux-amd64.tar.gz", Arch: "amd64", SHA256: strings.Repeat("a", 64)},
			{Name: "tgpwa-server-linux-arm64.tar.gz", Arch: "arm64", SHA256: strings.Repeat("b", 64)},
			{Name: "tgpwa-web-0.1.0.tar.gz", Arch: "any", SHA256: strings.Repeat("c", 64)},
		},
	}
	if err := manifest.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		file, err := manifest.FindForArch("tgpwa-server-linux-", arch)
		if err != nil {
			t.Fatalf("FindForArch(%s): %v", arch, err)
		}
		if file.Arch != arch {
			t.Fatalf("FindForArch(%s) вернул arch=%s", arch, file.Arch)
		}
	}
	web, err := manifest.FindForArch("tgpwa-web-", "arm64")
	if err != nil || web.Arch != "any" {
		t.Fatalf("FindForArch(web): %v %+v", err, web)
	}
	if _, err := manifest.FindForArch("tgpwa-server-linux-", "riscv64"); err == nil {
		t.Fatal("ожидалась ошибка для неизвестной архитектуры")
	}
}

func TestManifestRejectsTraversalAndBadSHA(t *testing.T) {
	bad := &Manifest{Version: "1", Files: []File{{Name: "../evil", Arch: "amd64", SHA256: strings.Repeat("a", 64)}}}
	if err := bad.Validate(); err == nil {
		t.Fatal("ожидалась ошибка path traversal")
	}
	bad = &Manifest{Version: "1", Files: []File{{Name: "ok", Arch: "amd64", SHA256: "zz"}}}
	if err := bad.Validate(); err == nil {
		t.Fatal("ожидалась ошибка sha256")
	}
}

func TestResolveURL(t *testing.T) {
	file := File{Name: "a.tar.gz"}
	got, err := file.ResolveURL("https://example.com/v0.1.0")
	if err != nil || got != "https://example.com/v0.1.0/a.tar.gz" {
		t.Fatalf("ResolveURL: %q %v", got, err)
	}
	file = File{Name: "a.tar.gz", URL: "https://cdn.example.com/a.tar.gz"}
	got, err = file.ResolveURL("https://example.com")
	if err != nil || got != "https://cdn.example.com/a.tar.gz" {
		t.Fatalf("ResolveURL absolute: %q %v", got, err)
	}
}

func TestDownloadFileAndFetchManifest(t *testing.T) {
	payload := []byte("artifact-data")
	sum := sha256.Sum256(payload)
	manifestJSON := `{"version":"1.0.0","channel":"stable","protocol_version":1,"files":[{"name":"a.bin","arch":"any","sha256":"` + hex.EncodeToString(sum[:]) + `"}]}`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/release.json":
			_, _ = w.Write([]byte(manifestJSON))
		case "/a.bin":
			_, _ = w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	ctx := context.Background()
	manifest, _, err := FetchManifest(ctx, server.Client(), server.URL+"/release.json")
	if err != nil {
		t.Fatalf("FetchManifest: %v", err)
	}
	file, err := manifest.FindForArch("a.", "arm64")
	if err != nil {
		t.Fatalf("FindForArch: %v", err)
	}

	dest := filepath.Join(t.TempDir(), "a.bin")
	if err := DownloadFile(ctx, server.Client(), server.URL+"/a.bin", dest, file.SHA256); err != nil {
		t.Fatalf("DownloadFile: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("содержимое: %q %v", got, err)
	}
	if err := DownloadFile(ctx, server.Client(), server.URL+"/a.bin", dest+".bad", strings.Repeat("0", 64)); err == nil {
		t.Fatal("ожидалась ошибка sha256")
	}
}

func TestVerifyMinisign(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyID := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	data := []byte("release payload")
	trusted := "timestamp:1"

	pubBlob := append(append([]byte("Ed"), keyID...), public...)
	pubText := "untrusted comment: test key\n" + base64.StdEncoding.EncodeToString(pubBlob) + "\n"

	// legacy Ed: подпись по сырым данным
	legacySig := ed25519.Sign(private, data)
	// современный ED: Blake2b-512 от данных
	digest := blake2b.Sum512(data)
	hashedSig := ed25519.Sign(private, digest[:])

	for name, tc := range map[string]struct {
		alg string
		sig []byte
	}{
		"legacy": {"Ed", legacySig},
		"hashed": {"ED", hashedSig},
	} {
		globalSig := ed25519.Sign(private, append(append([]byte{}, tc.sig...), []byte(trusted)...))
		sigBlob := append(append([]byte(tc.alg), keyID...), tc.sig...)
		sigText := "untrusted comment: test sig\n" + base64.StdEncoding.EncodeToString(sigBlob) +
			"\ntrusted comment: " + trusted + "\n" + base64.StdEncoding.EncodeToString(globalSig) + "\n"
		if err := VerifyMinisign([]byte(pubText), []byte(sigText), data); err != nil {
			t.Fatalf("%s: VerifyMinisign: %v", name, err)
		}
		if err := VerifyMinisign([]byte(pubText), []byte(sigText), []byte("tampered")); err == nil {
			t.Fatalf("%s: ожидалась ошибка для изменённых данных", name)
		}
	}
}
