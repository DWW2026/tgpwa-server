// SPDX-License-Identifier: AGPL-3.0-only

package assets

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// DefaultHTTPClient возвращает клиент с разумными таймаутами.
func DefaultHTTPClient() *http.Client {
	return &http.Client{Timeout: 0}
}

// FetchBytes скачивает небольшой файл (например, .minisig).
func FetchBytes(ctx context.Context, client *http.Client, fileURL string, limit int64) ([]byte, error) {
	if client == nil {
		client = http.DefaultClient
	}
	if limit <= 0 {
		limit = 1 << 20
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fileURL, nil)
	if err != nil {
		return nil, fmt.Errorf("assets: запрос %s: %w", fileURL, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("assets: скачивание %s: %w", fileURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("assets: %s вернул HTTP %d", fileURL, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, fmt.Errorf("assets: чтение %s: %w", fileURL, err)
	}
	return data, nil
}

// FetchManifest скачивает release.json и возвращает манифест и сырые байты.
func FetchManifest(ctx context.Context, client *http.Client, manifestURL string) (*Manifest, []byte, error) {
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("assets: запрос манифеста: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("assets: скачивание манифеста: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("assets: манифест вернул HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, nil, fmt.Errorf("assets: чтение манифеста: %w", err)
	}
	manifest, err := LoadManifest(data)
	if err != nil {
		return nil, nil, err
	}
	return manifest, data, nil
}

// DownloadFile скачивает файл и проверяет sha256 до переименования.
func DownloadFile(ctx context.Context, client *http.Client, fileURL, dest, wantSHA string) error {
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fileURL, nil)
	if err != nil {
		return fmt.Errorf("assets: запрос %s: %w", fileURL, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("assets: скачивание %s: %w", fileURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("assets: %s вернул HTTP %d", fileURL, resp.StatusCode)
	}

	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return fmt.Errorf("assets: каталог для %s: %w", dest, err)
	}
	tmp := dest + ".part"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("assets: создание %s: %w", tmp, err)
	}

	hash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, hash), resp.Body); err != nil {
		out.Close()
		os.Remove(tmp)
		return fmt.Errorf("assets: запись %s: %w", tmp, err)
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("assets: закрытие %s: %w", tmp, err)
	}

	got := hex.EncodeToString(hash.Sum(nil))
	if !strings.EqualFold(got, wantSHA) {
		os.Remove(tmp)
		return fmt.Errorf("assets: sha256 %s не совпал: получен %s", filepath.Base(dest), got)
	}
	if err := os.Rename(tmp, dest); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("assets: переименование %s: %w", dest, err)
	}
	return nil
}

// SHA256File считает sha256 файла.
func SHA256File(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// VerifyFile проверяет sha256 существующего файла.
func VerifyFile(path, wantSHA string) error {
	got, err := SHA256File(path)
	if err != nil {
		return fmt.Errorf("assets: чтение %s: %w", path, err)
	}
	if !strings.EqualFold(got, wantSHA) {
		return fmt.Errorf("assets: sha256 %s не совпал", filepath.Base(path))
	}
	return nil
}
