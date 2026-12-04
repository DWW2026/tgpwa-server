// SPDX-License-Identifier: AGPL-3.0-only

package runner

import (
	"bytes"
	"strings"
	"testing"

	"github.com/DWW2026/tgpwa-server/installer/core/steps"
)

// TestHandleMasksSecrets проверяет, что секреты не попадают ни в потоковый
// лог (Out), ни в callback UI: строки проходят через Masker.
func TestHandleMasksSecrets(t *testing.T) {
	secrets := []string{"s3cr3t-token", "p@ssw0rd"}
	var out bytes.Buffer
	r := &Runner{Masker: steps.NewMasker(secrets...), Out: &out}

	r.handle("Authorization: Bearer s3cr3t-token")
	r.handle("password=p@ssw0rd")

	got := out.String()
	for _, secret := range secrets {
		if strings.Contains(got, secret) {
			t.Fatalf("секрет %q утёк в лог: %q", secret, got)
		}
	}
	if !strings.Contains(got, "***") {
		t.Fatalf("секреты не замаскированы: %q", got)
	}
}

// TestHandleMasksSecretsInCallback проверяет, что в UI (OnLine) попадает уже
// замаскированная строка.
func TestHandleMasksSecretsInCallback(t *testing.T) {
	var seen []string
	r := &Runner{
		Masker: steps.NewMasker("tok-123"),
		OnLine: func(line string) { seen = append(seen, line) },
	}
	r.handle("value=tok-123")

	if len(seen) != 1 {
		t.Fatalf("OnLine вызван %d раз, ожидалось 1", len(seen))
	}
	if strings.Contains(seen[0], "tok-123") {
		t.Fatalf("секрет утёк в UI: %q", seen[0])
	}
}
