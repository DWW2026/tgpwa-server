// SPDX-License-Identifier: AGPL-3.0-only

package profile

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestProfileSchemaHasNoSecrets гарантирует, что сериализованный профиль не
// содержит полей для паролей, ключевых фраз, токенов и api_hash. Секреты
// хранятся только в памяти процесса или в OS keyring, но не в профиле.
func TestProfileSchemaHasNoSecrets(t *testing.T) {
	profile := Profile{
		Name:        "prod",
		Host:        "203.0.113.10",
		Port:        22,
		User:        "root",
		KeyFile:     "/home/user/.ssh/id_ed25519",
		Fingerprint: "SHA256:abcdef",
		Source:      "release",
		Version:     "0.1.4",
		Arch:        "arm64",
	}
	data, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}

	lower := strings.ToLower(string(data))
	for _, field := range []string{"password", "passwd", "passphrase", "secret", "token", "api_hash", "private_key"} {
		if strings.Contains(lower, field) {
			t.Errorf("в профиле найдено секретное поле %q: %s", field, data)
		}
	}
}
