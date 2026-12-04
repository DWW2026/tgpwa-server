// SPDX-License-Identifier: AGPL-3.0-only

// Package e2e содержит сквозные тесты инсталлятора против фейкового
// release-сервера: манифест, minisign-подпись, выбор архитектуры и
// скачивание артефактов с проверкой sha256.
package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/blake2b"

	"github.com/DWW2026/tgpwa-server/installer/core/assets"
)

type fakeRelease struct {
	server   *httptest.Server
	pubText  []byte
	manifest []byte
	payloads map[string][]byte
}

func newFakeRelease(t *testing.T) *fakeRelease {
	t.Helper()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyID := []byte{9, 8, 7, 6, 5, 4, 3, 2}
	pubBlob := append(append([]byte("Ed"), keyID...), public...)
	pubText := []byte("untrusted comment: e2e key\n" + base64.StdEncoding.EncodeToString(pubBlob) + "\n")

	payloads := map[string][]byte{
		"tgpwa-server-linux-amd64.tar.gz": []byte("amd64 artifact"),
		"tgpwa-server-linux-arm64.tar.gz": []byte("arm64 artifact"),
	}
	files := make([]assets.File, 0, len(payloads))
	for name, data := range payloads {
		arch := "amd64"
		if name == "tgpwa-server-linux-arm64.tar.gz" {
			arch = "arm64"
		}
		sum := sha256.Sum256(data)
		files = append(files, assets.File{
			Name:   name,
			Arch:   arch,
			SHA256: hex.EncodeToString(sum[:]),
			Size:   int64(len(data)),
		})
	}

	manifest := assets.Manifest{
		Version:         "0.1.4",
		Channel:         "stable",
		ProtocolVersion: 1,
		Files:           files,
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}

	// minisign ED: подпись по Blake2b-512 от данных release.json.
	digest := blake2b.Sum512(manifestJSON)
	sig := ed25519.Sign(private, digest[:])
	trusted := "timestamp:1700000000"
	globalSig := ed25519.Sign(private, append(append([]byte{}, sig...), []byte(trusted)...))
	sigBlob := append(append([]byte("ED"), keyID...), sig...)
	sigText := []byte("untrusted comment: e2e sig\n" +
		base64.StdEncoding.EncodeToString(sigBlob) + "\n" +
		"trusted comment: " + trusted + "\n" +
		base64.StdEncoding.EncodeToString(globalSig) + "\n")

	rel := &fakeRelease{pubText: pubText, manifest: manifestJSON, payloads: payloads}
	rel.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/release.json":
			_, _ = w.Write(manifestJSON)
		case "/release.json.minisig":
			_, _ = w.Write(sigText)
		default:
			data, ok := payloads[filepath.Base(r.URL.Path)]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(data)
		}
	}))
	t.Cleanup(rel.server.Close)
	return rel
}

// TestReleaseFlow проверяет полный путь: подпись манифеста → выбор файла под
// архитектуру → скачивание с проверкой sha256 — для amd64 и arm64.
func TestReleaseFlow(t *testing.T) {
	rel := newFakeRelease(t)
	ctx := context.Background()

	manifest, raw, err := assets.FetchManifest(ctx, rel.server.Client(), rel.server.URL+"/release.json")
	if err != nil {
		t.Fatalf("FetchManifest: %v", err)
	}
	if string(raw) != string(rel.manifest) {
		t.Fatal("сырые байты манифеста не совпали")
	}

	sig, err := assets.FetchBytes(ctx, rel.server.Client(), rel.server.URL+"/release.json.minisig", 1<<20)
	if err != nil {
		t.Fatalf("FetchBytes(minisig): %v", err)
	}
	if err := assets.VerifyMinisign(rel.pubText, sig, raw); err != nil {
		t.Fatalf("VerifyMinisign: %v", err)
	}

	for _, arch := range []string{"amd64", "arm64"} {
		file, err := manifest.FindForArch("tgpwa-server-linux-", arch)
		if err != nil {
			t.Fatalf("FindForArch(%s): %v", arch, err)
		}
		url, err := file.ResolveURL(rel.server.URL)
		if err != nil {
			t.Fatalf("ResolveURL(%s): %v", arch, err)
		}
		dest := filepath.Join(t.TempDir(), file.Name)
		if err := assets.DownloadFile(ctx, rel.server.Client(), url, dest, file.SHA256); err != nil {
			t.Fatalf("DownloadFile(%s): %v", arch, err)
		}
		got, err := os.ReadFile(dest)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(rel.payloads[file.Name]) {
			t.Fatalf("содержимое %s не совпало", arch)
		}
	}
}

// TestReleaseRejectsTamperedManifest проверяет, что изменённый манифест
// не проходит проверку подписи.
func TestReleaseRejectsTamperedManifest(t *testing.T) {
	rel := newFakeRelease(t)
	sig, err := assets.FetchBytes(context.Background(), rel.server.Client(),
		rel.server.URL+"/release.json.minisig", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := assets.VerifyMinisign(rel.pubText, sig, []byte(`{"version":"evil"}`)); err == nil {
		t.Fatal("ожидалась ошибка проверки подписи")
	}
}
