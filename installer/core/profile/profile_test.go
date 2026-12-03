// SPDX-License-Identifier: AGPL-3.0-only

package profile

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestStoreRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "profiles.json")
	store := New(path)
	if err := store.Upsert(Profile{Name: "prod", Host: "203.0.113.10", User: "root", Arch: "arm64"}); err != nil {
		t.Fatal(err)
	}
	if err := store.Upsert(Profile{Name: "stage", Host: "example.com", Port: 2222, User: "deploy"}); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Windows не хранит POSIX-права: chmod 0600 не отражается в Mode().Perm().
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("права профиля: %o", info.Mode().Perm())
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.List()) != 2 {
		t.Fatalf("profiles=%d", len(loaded.List()))
	}
	got, ok := loaded.Get("stage")
	if !ok || got.Port != 2222 {
		t.Fatalf("Get(stage): %+v %v", got, ok)
	}
	if err := loaded.Delete("prod"); err != nil {
		t.Fatal(err)
	}
	if _, ok := loaded.Get("prod"); ok {
		t.Fatal("профиль не удалён")
	}
}

func TestProfileValidate(t *testing.T) {
	profile := Profile{Name: "x", Host: "h", User: "u"}
	if err := profile.Validate(); err != nil {
		t.Fatal(err)
	}
	if profile.Port != 22 {
		t.Fatalf("порт по умолчанию: %d", profile.Port)
	}
	bad := Profile{Name: "x", Host: "h", User: "u", Arch: "riscv"}
	if err := bad.Validate(); err == nil {
		t.Fatal("ожидалась ошибка архитектуры")
	}
}
