// SPDX-License-Identifier: AGPL-3.0-only

package steps

import (
	"sort"
	"strings"
	"sync"
)

// Masker заменяет секреты на *** в логах и UI.
type Masker struct {
	mu       sync.RWMutex
	secrets  []string
	replacer *strings.Replacer
}

// NewMasker создаёт маскировщик с начальным набором секретов.
func NewMasker(secrets ...string) *Masker {
	masker := &Masker{}
	for _, secret := range secrets {
		masker.Add(secret)
	}
	return masker
}

// Add добавляет секрет. Пустые строки игнорируются.
func (m *Masker) Add(secret string) {
	if secret == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.secrets {
		if existing == secret {
			return
		}
	}
	m.secrets = append(m.secrets, secret)
	m.rebuildLocked()
}

func (m *Masker) rebuildLocked() {
	ordered := append([]string(nil), m.secrets...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return len(ordered[i]) > len(ordered[j])
	})
	pairs := make([]string, 0, len(ordered)*2)
	for _, secret := range ordered {
		pairs = append(pairs, secret, "***")
	}
	m.replacer = strings.NewReplacer(pairs...)
}

// Mask возвращает строку с замаскированными секретами.
func (m *Masker) Mask(text string) string {
	m.mu.RLock()
	replacer := m.replacer
	m.mu.RUnlock()
	if replacer == nil {
		return text
	}
	return replacer.Replace(text)
}
