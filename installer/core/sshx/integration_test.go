// SPDX-License-Identifier: AGPL-3.0-only

package sshx

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Интеграционный тест SSH-транспорта против реального sshd. Запускается
// только когда задан TGPWA_TEST_SSH_ADDR (host:port). В CI поднимается
// контейнер sshd (см. job ssh-integration в .github/workflows/ci.yml).
//
// Переменные:
//
//	TGPWA_TEST_SSH_ADDR     host:port sshd (обязательна)
//	TGPWA_TEST_SSH_USER     логин (по умолчанию tgpwa)
//	TGPWA_TEST_SSH_PASSWORD пароль (по умолчанию tgpwa)
//	TGPWA_TEST_SSH_KEY      путь к приватному ключу (альтернатива паролю)
func sshTestConfig(t *testing.T) (Config, bool) {
	t.Helper()
	addr := os.Getenv("TGPWA_TEST_SSH_ADDR")
	if addr == "" {
		t.Skip("TGPWA_TEST_SSH_ADDR не задан: интеграционный SSH-тест пропущен")
	}
	host, port := addr, 22
	if h, p, found := strings.Cut(addr, ":"); found {
		host = h
		if n, err := strconv.Atoi(p); err == nil && n > 0 {
			port = n
		}
	}
	user := envOr("TGPWA_TEST_SSH_USER", "tgpwa")
	auth := Auth{KeyFile: os.Getenv("TGPWA_TEST_SSH_KEY")}
	if auth.KeyFile == "" {
		auth.Password = envOr("TGPWA_TEST_SSH_PASSWORD", "tgpwa")
	}
	return Config{
		Host:             host,
		Port:             port,
		User:             user,
		Auth:             auth,
		Timeout:          10 * time.Second,
		AllowUnknownHost: true, // тестовый контейнер: host key не пиннится
	}, true
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// TestIntegrationSSH проверяет Detect, Run/Output, RunEnv, UploadBytes и
// чтение загруженного файла на реальном sshd.
func TestIntegrationSSH(t *testing.T) {
	cfg, ok := sshTestConfig(t)
	if !ok {
		return
	}
	ctx := context.Background()
	client, err := Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()

	if fp := client.Fingerprint(); !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("неожиданный отпечаток host key: %q", fp)
	}

	info, err := client.Detect(ctx)
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if info.OS != "Linux" {
		t.Fatalf("OS=%q, ожидался Linux", info.OS)
	}
	if info.Arch != "amd64" && info.Arch != "arm64" {
		t.Fatalf("Arch=%q", info.Arch)
	}

	out, err := client.Output(ctx, "echo tgpwa-e2e")
	if err != nil || out != "tgpwa-e2e" {
		t.Fatalf("Output: %q %v", out, err)
	}

	var buf bytes.Buffer
	if err := client.RunEnv(ctx, `sh -c 'printf %s "$TGPWA_PROBE"'`, map[string]string{
		"TGPWA_PROBE": "hello env",
	}, &buf, os.Stderr); err != nil {
		t.Fatalf("RunEnv: %v", err)
	}
	if buf.String() != "hello env" {
		t.Fatalf("RunEnv вывод: %q", buf.String())
	}

	remote := "/tmp/tgpwa-e2e-" + strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	payload := []byte("tgpwa sftp payload")
	if err := client.UploadBytes(ctx, payload, remote, 0o600); err != nil {
		t.Fatalf("UploadBytes: %v", err)
	}
	got, err := client.Output(ctx, "cat "+Quote(remote)+" && rm -f "+Quote(remote))
	if err != nil {
		t.Fatalf("cat uploaded: %v", err)
	}
	if got != string(payload) {
		t.Fatalf("содержимое загруженного файла: %q", got)
	}
}
