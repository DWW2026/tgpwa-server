// SPDX-License-Identifier: AGPL-3.0-only

// Package serverinstall реализует сценарий установки пользовательского VPS.
package serverinstall

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/DWW2026/tgpwa-server/installer/core/assets"
	"github.com/DWW2026/tgpwa-server/installer/core/runner"
	"github.com/DWW2026/tgpwa-server/installer/core/sshx"
	"github.com/DWW2026/tgpwa-server/installer/core/steps"
	"github.com/DWW2026/tgpwa-server/installer/core/validate"
)

// Mode — режим работы мастера.
type Mode string

const (
	ModeInstall   Mode = "install"
	ModeUpgrade   Mode = "upgrade"
	ModeUninstall Mode = "uninstall"
)

// Config — параметры установки.
type Config struct {
	SSH           sshx.Config
	Mode          Mode
	AcceptHostKey bool

	LocalDir       string
	ManifestURL    string
	Version        string
	MinisignPubKey string

	Domain      string
	Email       string
	LicenseURL  string
	LicenseCA   string
	LicenseSPKI string
	RootPubKey  string
	TelegramID  string
	PhoneHash   string
	APIMode     string
	APIID       string
	APIHash     string
	APIHashFile string
	ClientName  string

	PWAPassword string
	P12Password string

	NoCaddy        bool
	DryRun         bool
	NonInteractive bool
	Doctor         bool

	Out io.Writer
}

type localSource struct {
	binary string
	web    string
	tools  string
	script string
}

// Run выполняет полный сценарий установки.
func Run(ctx context.Context, cfg Config) error {
	if cfg.Out == nil {
		cfg.Out = io.Discard
	}
	if cfg.Mode == "" {
		cfg.Mode = ModeInstall
	}
	if err := validateConfig(&cfg); err != nil {
		return err
	}

	cfg.SSH.OnUnknownHost = func(host, fingerprint string) error {
		if cfg.AcceptHostKey {
			printf(cfg.Out, "host key %s: %s (принят)\n", host, fingerprint)
			return nil
		}
		return fmt.Errorf("неизвестный host key %s: %s; укажите --host-key или --accept-host-key", host, fingerprint)
	}

	client, err := sshx.Dial(ctx, cfg.SSH)
	if err != nil {
		return err
	}
	defer client.Close()

	printf(cfg.Out, "SSH: %s@%s, host key %s\n", cfg.SSH.User, hostPort(cfg.SSH), client.Fingerprint())
	info, err := client.Detect(ctx)
	if err != nil {
		return err
	}
	printf(cfg.Out, "VPS: %s %s, arch %s (linux-%s)\n", info.OS, info.Kernel, info.RawArch, info.Arch)
	if !info.Systemd {
		return fmt.Errorf("на VPS не найден systemd")
	}
	if err := client.CheckSudo(ctx); err != nil {
		return fmt.Errorf("sudo без пароля недоступен: %w", err)
	}
	printf(cfg.Out, "sudo: доступен\n")

	source, cleanup, err := prepareSource(ctx, cfg, info.Arch, cfg.Out)
	if err != nil {
		return err
	}
	defer cleanup()

	masker := steps.NewMasker()
	tracker := steps.NewTracker()
	run := &runner.Runner{Client: client, Masker: masker, Tracker: tracker, Out: cfg.Out}

	remoteDir, err := run.TempDir(ctx)
	if err != nil {
		return err
	}
	defer func() {
		_ = run.Run(ctx, "rm -rf "+sshx.Quote(remoteDir), false)
	}()

	printf(cfg.Out, "загрузка файлов в %s\n", remoteDir)
	if err := uploadSource(ctx, client, source, remoteDir); err != nil {
		return err
	}

	answers := buildAnswers(cfg)
	secrets, err := buildSecrets(cfg)
	if err != nil {
		return err
	}
	for _, value := range secrets {
		masker.Add(value)
	}
	if err := client.UploadBytes(ctx, []byte(answers), path.Join(remoteDir, "answers"), 0o600); err != nil {
		return err
	}
	if err := client.UploadBytes(ctx, []byte(secretsFile(secrets)), path.Join(remoteDir, "secrets"), 0o600); err != nil {
		return err
	}

	args := []string{
		"--source-dir", path.Join(remoteDir, "src"),
		"--answer-file", path.Join(remoteDir, "answers"),
		"--secrets-file", path.Join(remoteDir, "secrets"),
		"--non-interactive",
	}
	if cfg.NoCaddy {
		args = append(args, "--no-caddy")
	}
	if cfg.DryRun {
		args = append(args, "--dry-run")
	}
	switch cfg.Mode {
	case ModeUpgrade:
		args = append(args, "--upgrade")
	case ModeUninstall:
		args = append(args, "--uninstall")
	}

	printf(cfg.Out, "запуск установщика (%s)\n", cfg.Mode)
	if err := run.RunScript(ctx, path.Join(remoteDir, "install-server.sh"), args, true); err != nil {
		return fmt.Errorf("установщик завершился с ошибкой: %w", err)
	}

	if cfg.Doctor && cfg.Mode != ModeUninstall {
		printf(cfg.Out, "диагностика tgpwa-doctor\n")
		_ = run.Run(ctx, "command -v tgpwa-doctor >/dev/null 2>&1 && tgpwa-doctor", true)
	}

	if cfg.Mode != ModeUninstall {
		printf(cfg.Out, "\nГотово.\n  URL:          https://%s\n  Пароль PWA:   %s\n  Пароль P12:   %s\n",
			cfg.Domain, secrets["PWA_PASSWORD"], secrets["P12_PASSWORD"])
	}
	return nil
}

func validateConfig(cfg *Config) error {
	if cfg.SSH.Host == "" || cfg.SSH.User == "" {
		return fmt.Errorf("нужны --host и --user")
	}
	if cfg.SSH.Port == 0 {
		cfg.SSH.Port = 22
	}
	if err := validate.Port(cfg.SSH.Port); err != nil {
		return err
	}
	if cfg.APIMode == "" {
		cfg.APIMode = "default"
	}
	switch cfg.APIMode {
	case "default", "custom":
	default:
		return fmt.Errorf("--api-mode должен быть default или custom")
	}
	if cfg.APIMode == "custom" {
		if cfg.APIID == "" {
			return fmt.Errorf("для custom-режима нужен --api-id")
		}
		if cfg.APIHash == "" && cfg.APIHashFile == "" {
			return fmt.Errorf("для custom-режима нужен --api-hash-file")
		}
	}
	if cfg.Mode != ModeUninstall {
		if err := validate.Domain(cfg.Domain); err != nil {
			return err
		}
	}
	if cfg.Email != "" {
		if err := validate.Email(cfg.Email); err != nil {
			return err
		}
	}
	if cfg.LicenseURL != "" && !strings.HasPrefix(cfg.LicenseURL, "https://") {
		return fmt.Errorf("--license-url должен начинаться с https://")
	}
	if err := validate.OptionalHex64(cfg.RootPubKey, "root pubkey"); err != nil {
		return err
	}
	if err := validate.OptionalHex64(cfg.LicenseSPKI, "license SPKI"); err != nil {
		return err
	}
	if cfg.LocalDir == "" && cfg.ManifestURL == "" && cfg.Version == "" {
		// будет использован releases/latest/download/release.json
	}
	if cfg.ClientName == "" {
		cfg.ClientName = "phone"
	}
	return nil
}

func prepareSource(ctx context.Context, cfg Config, arch string, out io.Writer) (localSource, func(), error) {
	if cfg.LocalDir != "" {
		source, err := findLocalSource(cfg.LocalDir)
		if err != nil {
			return localSource{}, func() {}, err
		}
		return source, func() {}, nil
	}
	return downloadSource(ctx, cfg, arch, out)
}

func findLocalSource(dir string) (localSource, error) {
	var source localSource
	for _, candidate := range []string{
		filepath.Join(dir, "tgpwa-server"),
		filepath.Join(dir, "bin", "tgpwa-server"),
		filepath.Join(dir, "build", "bin", "tgpwa-server"),
	} {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			source.binary = candidate
			break
		}
	}
	if source.binary == "" {
		return source, fmt.Errorf("в %s не найден исполняемый tgpwa-server", dir)
	}
	source.web = filepath.Join(dir, "web")
	if _, err := os.Stat(filepath.Join(source.web, "index.html")); err != nil {
		return source, fmt.Errorf("в %s нет web/index.html", dir)
	}
	source.tools = filepath.Join(dir, "tools")
	if _, err := os.Stat(source.tools); err != nil {
		return source, fmt.Errorf("в %s нет каталога tools", dir)
	}
	source.script = filepath.Join(dir, "install", "install-server.sh")
	if _, err := os.Stat(source.script); err != nil {
		return source, fmt.Errorf("в %s нет install/install-server.sh", dir)
	}
	return source, nil
}

func downloadSource(ctx context.Context, cfg Config, arch string, out io.Writer) (localSource, func(), error) {
	manifestURL := cfg.ManifestURL
	if manifestURL == "" {
		if cfg.Version == "" {
			manifestURL = "https://github.com/DWW2026/tgpwa-server/releases/latest/download/release.json"
		} else {
			version := strings.TrimPrefix(cfg.Version, "v")
			manifestURL = fmt.Sprintf("https://github.com/DWW2026/tgpwa-server/releases/download/v%s/release.json", version)
		}
	}
	client := assets.DefaultHTTPClient()
	manifest, raw, err := assets.FetchManifest(ctx, client, manifestURL)
	if err != nil {
		return localSource{}, func() {}, err
	}
	if cfg.MinisignPubKey != "" {
		signature, err := assets.FetchBytes(ctx, client, manifestURL+".minisig", 1<<20)
		if err != nil {
			return localSource{}, func() {}, fmt.Errorf("подпись release.json: %w", err)
		}
		if err := assets.VerifyMinisign([]byte(cfg.MinisignPubKey), signature, raw); err != nil {
			return localSource{}, func() {}, err
		}
		printf(out, "release.json: подпись верна\n")
	}
	file, err := manifest.FindForArch("tgpwa-server-linux-", arch)
	if err != nil {
		return localSource{}, func() {}, err
	}
	baseURL := strings.TrimSuffix(manifestURL, "/release.json")
	fileURL, err := file.ResolveURL(baseURL)
	if err != nil {
		return localSource{}, func() {}, err
	}

	tmp, err := os.MkdirTemp("", "tgpwa-install-server-*")
	if err != nil {
		return localSource{}, func() {}, err
	}
	cleanup := func() { _ = os.RemoveAll(tmp) }
	archive := filepath.Join(tmp, file.Name)
	printf(out, "скачивание %s\n", file.Name)
	if err := assets.DownloadFile(ctx, client, fileURL, archive, file.SHA256); err != nil {
		cleanup()
		return localSource{}, func() {}, err
	}
	src := filepath.Join(tmp, "src")
	if err := extractTarGz(archive, src); err != nil {
		cleanup()
		return localSource{}, func() {}, err
	}
	source, err := findLocalSource(src)
	if err != nil {
		cleanup()
		return localSource{}, func() {}, err
	}
	return source, cleanup, nil
}

func uploadSource(ctx context.Context, client *sshx.Client, source localSource, remoteDir string) error {
	if err := client.UploadFile(ctx, source.binary, path.Join(remoteDir, "src", "tgpwa-server"), 0o755); err != nil {
		return err
	}
	if err := uploadDir(ctx, client, source.web, path.Join(remoteDir, "src", "web")); err != nil {
		return err
	}
	if err := uploadDir(ctx, client, source.tools, path.Join(remoteDir, "src", "tools")); err != nil {
		return err
	}
	return client.UploadFile(ctx, source.script, path.Join(remoteDir, "install-server.sh"), 0o700)
}

func uploadDir(ctx context.Context, client *sshx.Client, local, remote string) error {
	return filepath.Walk(local, func(current string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if current == local || info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(local, current)
		if err != nil {
			return err
		}
		target := path.Join(remote, filepath.ToSlash(rel))
		return client.UploadFile(ctx, current, target, info.Mode().Perm())
	})
}

func buildAnswers(cfg Config) string {
	var builder strings.Builder
	add := func(key, value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		builder.WriteString(key)
		builder.WriteByte('=')
		builder.WriteString(value)
		builder.WriteByte('\n')
	}
	add("DOMAIN", cfg.Domain)
	add("EMAIL", cfg.Email)
	add("LICENSE_URL", cfg.LicenseURL)
	add("LICENSE_CA", cfg.LicenseCA)
	add("LICENSE_SPKI", cfg.LicenseSPKI)
	add("ROOT_PUBKEY", cfg.RootPubKey)
	add("TELEGRAM_ID", cfg.TelegramID)
	add("PHONE_HASH", cfg.PhoneHash)
	add("API_MODE", cfg.APIMode)
	add("API_ID", cfg.APIID)
	add("CLIENT_NAME", cfg.ClientName)
	add("VERSION", cfg.Version)
	return builder.String()
}

func buildSecrets(cfg Config) (map[string]string, error) {
	secrets := make(map[string]string)
	if cfg.PWAPassword != "" {
		secrets["PWA_PASSWORD"] = cfg.PWAPassword
	} else {
		value, err := randomHex(16)
		if err != nil {
			return nil, err
		}
		secrets["PWA_PASSWORD"] = value
	}
	if cfg.P12Password != "" {
		secrets["P12_PASSWORD"] = cfg.P12Password
	} else {
		value, err := randomHex(10)
		if err != nil {
			return nil, err
		}
		secrets["P12_PASSWORD"] = value
	}
	if cfg.APIMode == "custom" {
		if cfg.APIHash != "" {
			secrets["API_HASH"] = strings.TrimSpace(cfg.APIHash)
		} else {
			data, err := readSecretFile(cfg.APIHashFile)
			if err != nil {
				return nil, fmt.Errorf("api-hash-file: %w", err)
			}
			secrets["API_HASH"] = strings.TrimSpace(data)
		}
	}
	return secrets, nil
}

func secretsFile(secrets map[string]string) string {
	var builder strings.Builder
	for _, key := range []string{"PWA_PASSWORD", "P12_PASSWORD", "API_HASH"} {
		if value := secrets[key]; value != "" {
			builder.WriteString(key)
			builder.WriteByte('=')
			builder.WriteString(value)
			builder.WriteByte('\n')
		}
	}
	return builder.String()
}

func readSecretFile(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("путь не задан")
	}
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

func randomHex(bytes int) (string, error) {
	buf := make([]byte, bytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func extractTarGz(archive, dest string) error {
	file, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	defer gz.Close()

	cleanDest := filepath.Clean(dest)
	if err := os.MkdirAll(cleanDest, 0o700); err != nil {
		return err
	}
	reader := tar.NewReader(gz)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(header.Name)
		if name == "." || name == "" {
			continue
		}
		if filepath.IsAbs(name) || name == ".." || strings.HasPrefix(name, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("недопустимый путь в архиве: %s", header.Name)
		}
		target := filepath.Join(cleanDest, name)
		if target != cleanDest && !strings.HasPrefix(target, cleanDest+string(os.PathSeparator)) {
			return fmt.Errorf("недопустимый путь в архиве: %s", header.Name)
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			mode := os.FileMode(header.Mode) & 0o777
			out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, reader); err != nil {
				out.Close()
				return err
			}
			if err := out.Close(); err != nil {
				return err
			}
		}
	}
}

func hostPort(cfg sshx.Config) string {
	port := cfg.Port
	if port == 0 {
		port = 22
	}
	return fmt.Sprintf("%s:%d", cfg.Host, port)
}

func printf(w io.Writer, format string, args ...any) {
	if w == nil {
		return
	}
	_, _ = fmt.Fprintf(w, format, args...)
}
