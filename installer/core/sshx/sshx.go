// SPDX-License-Identifier: AGPL-3.0-only

// Package sshx содержит SSH-транспорт для desktop-мастеров TGPWA:
// подключение с pinning host key, sudo, потоковый вывод и определение
// ОС и архитектуры удалённого VPS.
package sshx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Auth описывает способ аутентификации. Пароль и пароль ключа живут
// только в памяти процесса и не сериализуются.
type Auth struct {
	KeyFile       string
	KeyPassphrase string
	Password      string
	UseAgent      bool
}

// Config — параметры подключения к VPS.
type Config struct {
	Host              string
	Port              int
	User              string
	Auth              Auth
	Timeout           time.Duration
	KnownHostsPath    string
	PinnedFingerprint string
	AllowUnknownHost  bool
	OnUnknownHost     func(host, fingerprint string) error
}

// RemoteInfo — определённые по SSH параметры удалённой системы.
type RemoteInfo struct {
	OS      string
	RawArch string
	Arch    string
	Kernel  string
	Systemd bool
}

// Client — обёртка над ssh.Client.
type Client struct {
	cfg         Config
	client      *ssh.Client
	fingerprint string
	closers     []io.Closer
}

func (c Config) addr() string {
	port := c.Port
	if port == 0 {
		port = 22
	}
	return net.JoinHostPort(c.Host, strconv.Itoa(port))
}

func (c Config) timeout() time.Duration {
	if c.Timeout <= 0 {
		return 15 * time.Second
	}
	return c.Timeout
}

// Fingerprint возвращает отпечаток ключа в формате SHA256:base64.
func Fingerprint(key ssh.PublicKey) string {
	sum := sha256.Sum256(key.Marshal())
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func buildAuth(a Auth) ([]ssh.AuthMethod, []io.Closer, error) {
	var methods []ssh.AuthMethod
	var closers []io.Closer

	if a.KeyFile != "" {
		data, err := os.ReadFile(a.KeyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("sshx: чтение ключа %s: %w", a.KeyFile, err)
		}
		var signer ssh.Signer
		if a.KeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(data, []byte(a.KeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(data)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("sshx: разбор ключа %s: %w", a.KeyFile, err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}

	if a.UseAgent || (a.KeyFile == "" && a.Password == "") {
		if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
			conn, err := net.Dial("unix", sock)
			if err == nil {
				ag := agent.NewClient(conn)
				methods = append(methods, ssh.PublicKeysCallback(ag.Signers))
				closers = append(closers, conn)
			}
		}
	}

	if a.Password != "" {
		methods = append(methods, ssh.Password(a.Password))
	}

	if len(methods) == 0 {
		return nil, closers, errors.New("sshx: не задан способ аутентификации")
	}
	return methods, closers, nil
}

// Dial подключается к VPS. При отсутствии pinned-отпечатка вызывается
// OnUnknownHost для явного подтверждения (TOFU); без него подключение
// отклоняется, если не задан AllowUnknownHost.
func Dial(ctx context.Context, cfg Config) (*Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.Host == "" || cfg.User == "" {
		return nil, errors.New("sshx: host и user обязательны")
	}

	methods, closers, err := buildAuth(cfg.Auth)
	if err != nil {
		return nil, err
	}

	var serverFingerprint string
	hostKeyCallback := func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		serverFingerprint = Fingerprint(key)
		if cfg.PinnedFingerprint != "" {
			if subtle.ConstantTimeCompare([]byte(serverFingerprint), []byte(cfg.PinnedFingerprint)) != 1 {
				return fmt.Errorf("sshx: отпечаток host key не совпал: получен %s", serverFingerprint)
			}
			return nil
		}
		if cfg.KnownHostsPath != "" {
			if cb, err := knownhosts.New(cfg.KnownHostsPath); err == nil {
				if err := cb(hostname, remote, key); err == nil {
					return nil
				}
			}
		}
		if cfg.OnUnknownHost != nil {
			return cfg.OnUnknownHost(hostname, serverFingerprint)
		}
		if cfg.AllowUnknownHost {
			return nil
		}
		return fmt.Errorf("sshx: неизвестный host key %s; подтвердите отпечаток", serverFingerprint)
	}

	clientConfig := &ssh.ClientConfig{
		User:            cfg.User,
		Auth:            methods,
		HostKeyCallback: hostKeyCallback,
		Timeout:         cfg.timeout(),
	}

	dialer := net.Dialer{Timeout: cfg.timeout()}
	conn, err := dialer.DialContext(ctx, "tcp", cfg.addr())
	if err != nil {
		for _, c := range closers {
			_ = c.Close()
		}
		return nil, fmt.Errorf("sshx: подключение к %s: %w", cfg.addr(), err)
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, cfg.addr(), clientConfig)
	if err != nil {
		_ = conn.Close()
		for _, c := range closers {
			_ = c.Close()
		}
		return nil, fmt.Errorf("sshx: рукопожатие с %s: %w", cfg.addr(), err)
	}

	return &Client{
		cfg:         cfg,
		client:      ssh.NewClient(sshConn, chans, reqs),
		fingerprint: serverFingerprint,
		closers:     closers,
	}, nil
}

// Fingerprint возвращает отпечаток ключа сервера, полученный при подключении.
func (c *Client) Fingerprint() string { return c.fingerprint }

// Close закрывает SSH-соединение и вспомогательные ресурсы.
func (c *Client) Close() error {
	var first error
	if c.client != nil {
		first = c.client.Close()
	}
	for _, closer := range c.closers {
		if err := closer.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Run выполняет команду на VPS, направляя вывод в переданные writer'ы.
func (c *Client) Run(ctx context.Context, command string, stdout, stderr io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	session, err := c.client.NewSession()
	if err != nil {
		return fmt.Errorf("sshx: новая сессия: %w", err)
	}
	defer session.Close()

	session.Stdout = stdout
	session.Stderr = stderr

	done := make(chan error, 1)
	go func() { done <- session.Run(command) }()

	select {
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGTERM)
		_ = session.Close()
		return ctx.Err()
	case err := <-done:
		return err
	}
}

// RunInput выполняет команду с данными на stdin.
func (c *Client) RunInput(ctx context.Context, command string, stdin io.Reader, stdout, stderr io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	session, err := c.client.NewSession()
	if err != nil {
		return fmt.Errorf("sshx: новая сессия: %w", err)
	}
	defer session.Close()

	session.Stdin = stdin
	session.Stdout = stdout
	session.Stderr = stderr

	done := make(chan error, 1)
	go func() { done <- session.Run(command) }()

	select {
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGTERM)
		_ = session.Close()
		return ctx.Err()
	case err := <-done:
		return err
	}
}

// RunEnv выполняет команду с переменными окружения.
func (c *Client) RunEnv(ctx context.Context, command string, env map[string]string, stdout, stderr io.Writer) error {
	if len(env) == 0 {
		return c.Run(ctx, command, stdout, stderr)
	}
	var parts []string
	for key, value := range env {
		parts = append(parts, Quote(key)+"="+Quote(value))
	}
	return c.Run(ctx, "env "+strings.Join(parts, " ")+" "+command, stdout, stderr)
}

// CheckSudo проверяет доступность sudo без пароля.
func (c *Client) CheckSudo(ctx context.Context) error {
	return c.Run(ctx, "sudo -n true", io.Discard, io.Discard)
}

// RunSudo выполняет команду через sudo -n.
func (c *Client) RunSudo(ctx context.Context, command string, stdout, stderr io.Writer) error {
	return c.Run(ctx, "sudo -n -- "+command, stdout, stderr)
}

// Output выполняет команду и возвращает stdout без завершающих переводов.
func (c *Client) Output(ctx context.Context, command string) (string, error) {
	var out bytes.Buffer
	if err := c.Run(ctx, command, &out, io.Discard); err != nil {
		return "", err
	}
	return strings.TrimSpace(out.String()), nil
}

// Detect определяет ОС, архитектуру и наличие systemd на VPS.
func (c *Client) Detect(ctx context.Context) (RemoteInfo, error) {
	var info RemoteInfo
	osName, err := c.Output(ctx, "uname -s")
	if err != nil {
		return info, fmt.Errorf("sshx: uname -s: %w", err)
	}
	rawArch, err := c.Output(ctx, "uname -m")
	if err != nil {
		return info, fmt.Errorf("sshx: uname -m: %w", err)
	}
	kernel, err := c.Output(ctx, "uname -r")
	if err != nil {
		return info, fmt.Errorf("sshx: uname -r: %w", err)
	}
	arch, err := NormalizeArch(rawArch)
	if err != nil {
		return info, err
	}
	info.OS = osName
	info.RawArch = rawArch
	info.Arch = arch
	info.Kernel = kernel
	_, sysErr := c.Output(ctx, "command -v systemctl")
	info.Systemd = sysErr == nil
	return info, nil
}

// NormalizeArch приводит uname -m к именам релизных артефактов.
func NormalizeArch(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64":
		return "arm64", nil
	default:
		return "", fmt.Errorf("sshx: неподдерживаемая архитектура: %s", raw)
	}
}

// Quote экранирует строку для безопасной передачи в shell.
func Quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}
