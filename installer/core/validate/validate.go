// SPDX-License-Identifier: AGPL-3.0-only

// Package validate содержит общие валидаторы полей мастеров.
package validate

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

var (
	domainPattern   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
	serverIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,63}$`)
	hex64Pattern    = regexp.MustCompile(`^[0-9A-Fa-f]{64}$`)
	emailPattern    = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
)

// Domain проверяет DNS-имя.
func Domain(value string) error {
	if value == "" {
		return fmt.Errorf("домен не задан")
	}
	if len(value) > 253 {
		return fmt.Errorf("домен длиннее 253 символов")
	}
	if !domainPattern.MatchString(value) {
		return fmt.Errorf("некорректный домен: %s", value)
	}
	if strings.Contains(value, "..") || strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") {
		return fmt.Errorf("некорректный домен: %s", value)
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("некорректная метка домена: %q", label)
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("метка домена не может начинаться или заканчиваться дефисом: %q", label)
		}
	}
	return nil
}

// Host проверяет домен или IP-адрес.
func Host(value string) error {
	if net.ParseIP(value) != nil {
		return nil
	}
	return Domain(value)
}

// Port проверяет номер порта.
func Port(value int) error {
	if value < 1 || value > 65535 {
		return fmt.Errorf("порт вне диапазона 1..65535: %d", value)
	}
	return nil
}

// Email проверяет адрес электронной почты.
func Email(value string) error {
	if !emailPattern.MatchString(value) {
		return fmt.Errorf("некорректный email: %s", value)
	}
	return nil
}

// Hex64 проверяет 64 hex-символа (root pubkey, sha256).
func Hex64(value, label string) error {
	if !hex64Pattern.MatchString(value) {
		return fmt.Errorf("%s: ожидается 64 hex-символа", label)
	}
	return nil
}

// OptionalHex64 проверяет hex64, если значение не пустое.
func OptionalHex64(value, label string) error {
	if value == "" {
		return nil
	}
	return Hex64(value, label)
}

// CIDR проверяет сеть в формате CIDR.
func CIDR(value string) error {
	if _, _, err := net.ParseCIDR(value); err != nil {
		return fmt.Errorf("некорректный CIDR %q: %w", value, err)
	}
	return nil
}

// CIDRList проверяет список CIDR, разделённый пробелами или запятыми.
func CIDRList(value string) error {
	for _, item := range strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == ',' }) {
		if err := CIDR(item); err != nil {
			return err
		}
	}
	return nil
}

// ServerID проверяет идентификатор сервера лицензий.
func ServerID(value string) error {
	if !serverIDPattern.MatchString(value) {
		return fmt.Errorf("server_id: ожидается [A-Za-z0-9._-], 1..63 символа")
	}
	return nil
}

// Arch проверяет архитектуру релизных артефактов.
func Arch(value string) error {
	switch value {
	case "amd64", "arm64":
		return nil
	default:
		return fmt.Errorf("архитектура должна быть amd64 или arm64: %q", value)
	}
}

// DSN проверяет непустой PostgreSQL DSN.
func DSN(value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("DSN не задан")
	}
	if strings.HasPrefix(value, "postgres://") || strings.HasPrefix(value, "postgresql://") {
		return nil
	}
	if strings.Contains(value, "=") {
		return nil
	}
	return fmt.Errorf("DSN должен быть postgresql://... или KEY=VALUE")
}

// NonEmpty проверяет, что строка не пустая.
func NonEmpty(value, label string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s не задан", label)
	}
	return nil
}
