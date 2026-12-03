// SPDX-License-Identifier: AGPL-3.0-only

// tgpwa-install-server — CLI- и GUI-мастер установки пользовательского VPS.
// GUI собирается с тегом gui (см. gui.go).
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"github.com/DWW2026/tgpwa-server/installer/core/sshx"
	"github.com/DWW2026/tgpwa-server/installer/internal/serverinstall"
)

func main() {
	var (
		cfg         serverinstall.Config
		mode        string
		keyFile     string
		keyPassFile string
		passwordF   string
		hostKey     string
		localDir    string
		manifestURL string
		minisign    string
		apiHashFile string
		pwaPassFile string
		p12PassFile string
		logPath     string
		guiMode     bool
	)

	flag.StringVar(&cfg.SSH.Host, "host", "", "адрес VPS")
	flag.IntVar(&cfg.SSH.Port, "port", 22, "SSH-порт")
	flag.StringVar(&cfg.SSH.User, "user", "root", "SSH-пользователь")
	flag.StringVar(&keyFile, "key", "", "приватный SSH-ключ")
	flag.StringVar(&keyPassFile, "key-passphrase-file", "", "файл с паролем ключа (0600)")
	flag.StringVar(&passwordF, "password-file", "", "файл с паролем SSH (0600)")
	flag.BoolVar(&cfg.SSH.Auth.UseAgent, "agent", false, "использовать ssh-agent")
	flag.StringVar(&hostKey, "host-key", "", "pin host key (SHA256:...)")
	flag.BoolVar(&cfg.AcceptHostKey, "accept-host-key", false, "принять неизвестный host key (TOFU)")

	flag.StringVar(&mode, "mode", "install", "install|upgrade|uninstall")
	flag.StringVar(&localDir, "local-dir", "", "каталог с локальными артефактами")
	flag.StringVar(&manifestURL, "manifest-url", "", "URL release.json")
	flag.StringVar(&cfg.Version, "version", "", "версия релиза (например 0.1.0)")
	flag.StringVar(&minisign, "minisign-pubkey", "", "публичный minisign-ключ (файл или строка)")

	flag.StringVar(&cfg.Domain, "domain", "", "публичный домен инстанса")
	flag.StringVar(&cfg.Email, "email", "", "email для ACME")
	flag.StringVar(&cfg.LicenseURL, "license-url", "", "URL сервера лицензий")
	flag.StringVar(&cfg.LicenseCA, "license-ca", "", "CA сервера лицензий (локальный файл)")
	flag.StringVar(&cfg.LicenseSPKI, "license-spki", "", "SPKI-пиннинг сервера лицензий")
	flag.StringVar(&cfg.RootPubKey, "root-pubkey", "", "root pubkey Ed25519")
	flag.StringVar(&cfg.TelegramID, "telegram-id", "", "Telegram ID владельца")
	flag.StringVar(&cfg.PhoneHash, "phone-hash", "", "phone_hash")
	flag.StringVar(&cfg.APIMode, "api-mode", "default", "default|custom")
	flag.StringVar(&cfg.APIID, "api-id", "", "свой api_id")
	flag.StringVar(&apiHashFile, "api-hash-file", "", "файл с api_hash (0600)")
	flag.StringVar(&cfg.ClientName, "client-name", "phone", "имя клиентского сертификата")
	flag.StringVar(&pwaPassFile, "pwa-password-file", "", "файл с паролем PWA (0600)")
	flag.StringVar(&p12PassFile, "p12-password-file", "", "файл с паролем PKCS#12 (0600)")

	flag.BoolVar(&cfg.NoCaddy, "no-caddy", false, "не настраивать Caddy")
	flag.BoolVar(&cfg.DryRun, "dry-run", false, "только показать действия")
	flag.BoolVar(&cfg.NonInteractive, "non-interactive", true, "без вопросов")
	flag.BoolVar(&cfg.Doctor, "doctor", false, "запустить tgpwa-doctor после установки")
	flag.StringVar(&logPath, "log", "", "файл для дублирования лога")
	flag.BoolVar(&guiMode, "gui", false, "запустить GUI (сборка с -tags gui)")

	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "tgpwa-install-server — установка TGPWA на VPS пользователя\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if guiMode {
		if err := runGUI(); err != nil {
			fmt.Fprintln(os.Stderr, "gui:", err)
			os.Exit(2)
		}
		return
	}

	cfg.Mode = serverinstall.Mode(mode)
	cfg.SSH.PinnedFingerprint = hostKey
	cfg.SSH.Auth.KeyFile = keyFile
	cfg.LocalDir = localDir
	cfg.ManifestURL = manifestURL
	cfg.APIHashFile = apiHashFile

	if cfg.SSH.Port == 0 {
		cfg.SSH.Port = 22
	}
	if keyPassFile != "" {
		value, err := readSecret(keyPassFile)
		if err != nil {
			fail("key-passphrase-file: %v", err)
		}
		cfg.SSH.Auth.KeyPassphrase = value
	}
	if passwordF != "" {
		value, err := readSecret(passwordF)
		if err != nil {
			fail("password-file: %v", err)
		}
		cfg.SSH.Auth.Password = value
	}
	if pwaPassFile != "" {
		value, err := readSecret(pwaPassFile)
		if err != nil {
			fail("pwa-password-file: %v", err)
		}
		cfg.PWAPassword = value
	}
	if p12PassFile != "" {
		value, err := readSecret(p12PassFile)
		if err != nil {
			fail("p12-password-file: %v", err)
		}
		cfg.P12Password = value
	}
	if minisign != "" {
		value, err := readMaybeFile(minisign)
		if err != nil {
			fail("minisign-pubkey: %v", err)
		}
		cfg.MinisignPubKey = value
	}

	writer := io.Writer(os.Stdout)
	var logFile *os.File
	if logPath != "" {
		file, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			fail("log: %v", err)
		}
		logFile = file
		defer logFile.Close()
		writer = io.MultiWriter(os.Stdout, file)
	}
	cfg.Out = writer

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	if err := serverinstall.Run(ctx, cfg); err != nil {
		fail("%v", err)
	}
}

func readSecret(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("права %s должны быть 0600 или строже", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func readMaybeFile(value string) (string, error) {
	if info, err := os.Stat(value); err == nil && info.Mode().IsRegular() {
		data, err := os.ReadFile(value)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(data)), nil
	}
	return value, nil
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "ошибка: "+format+"\n", args...)
	os.Exit(1)
}

// runGUI переопределяется в gui.go при сборке с тегом gui.
var runGUI = func() error {
	return fmt.Errorf("GUI не собран; используйте сборку с -tags gui или CLI-флаги")
}

var _ = sshx.Quote
