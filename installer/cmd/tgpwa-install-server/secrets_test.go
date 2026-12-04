// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestSecretFlagsUseFiles гарантирует, что секреты (пароли, ключевые фразы,
// api_hash, токены) передаются мастеру только через файлы с правами 0600
// (--*-file), а не значениями в argv. Значения в argv утекают в историю
// оболочки и видны в списке процессов (ps).
func TestSecretFlagsUseFiles(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("чтение main.go: %v", err)
	}

	re := regexp.MustCompile(`flag\.(?:String|Int|Bool)Var\([^,]+,\s*"([^"]+)"`)
	matches := re.FindAllStringSubmatch(string(source), -1)
	if len(matches) == 0 {
		t.Fatal("не найдено ни одного определения флага")
	}

	secretWords := []string{"password", "passphrase", "secret", "token", "api-hash"}
	for _, match := range matches {
		name := match[1]
		lower := strings.ToLower(name)
		for _, word := range secretWords {
			if strings.Contains(lower, word) && !strings.HasSuffix(lower, "-file") {
				t.Errorf("флаг -%s похож на секрет, но не читается из файла (--*-file)", name)
			}
		}
	}
}
