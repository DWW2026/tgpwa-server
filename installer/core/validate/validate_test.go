// SPDX-License-Identifier: AGPL-3.0-only

package validate

import "testing"

func TestDomain(t *testing.T) {
	for _, value := range []string{"example.com", "tg.example.com", "a-b.example.org"} {
		if err := Domain(value); err != nil {
			t.Fatalf("Domain(%q): %v", value, err)
		}
	}
	for _, value := range []string{"", "-bad.com", "bad-.com", "a..b", "a_b.com"} {
		if err := Domain(value); err == nil {
			t.Fatalf("Domain(%q): ожидалась ошибка", value)
		}
	}
}

func TestHostPortEmail(t *testing.T) {
	if err := Host("203.0.113.10"); err != nil {
		t.Fatal(err)
	}
	if err := Host("example.com"); err != nil {
		t.Fatal(err)
	}
	if err := Port(0); err == nil {
		t.Fatal("порт 0 должен быть неверным")
	}
	if err := Port(443); err != nil {
		t.Fatal(err)
	}
	if err := Email("admin@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := Email("bad"); err == nil {
		t.Fatal("ожидалась ошибка email")
	}
}

func TestHexCIDRServerID(t *testing.T) {
	if err := Hex64("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "root"); err != nil {
		t.Fatal(err)
	}
	if err := Hex64("zz", "root"); err == nil {
		t.Fatal("ожидалась ошибка hex")
	}
	if err := CIDRList("10.0.0.0/8 192.168.0.0/16"); err != nil {
		t.Fatal(err)
	}
	if err := CIDR("10.0.0.0/33"); err == nil {
		t.Fatal("ожидалась ошибка CIDR")
	}
	if err := ServerID("lic-eu-1"); err != nil {
		t.Fatal(err)
	}
	if err := ServerID("bad/id"); err == nil {
		t.Fatal("ожидалась ошибка server_id")
	}
	if err := Arch("amd64"); err != nil {
		t.Fatal(err)
	}
	if err := Arch("riscv64"); err == nil {
		t.Fatal("ожидалась ошибка архитектуры")
	}
	if err := DSN("postgresql://tgpwa@/tgpwa"); err != nil {
		t.Fatal(err)
	}
	if err := DSN("host=127.0.0.1 user=tgpwa"); err != nil {
		t.Fatal(err)
	}
	if err := DSN("   "); err == nil {
		t.Fatal("ожидалась ошибка DSN")
	}
}
