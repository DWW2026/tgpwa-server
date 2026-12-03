// SPDX-License-Identifier: AGPL-3.0-only

// Package assets отвечает за release.json, выбор файлов под архитектуру,
// скачивание и проверку целостности артефактов.
package assets

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var sha256Pattern = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// File — один файл релиза.
type File struct {
	Name   string `json:"name"`
	Arch   string `json:"arch"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size,omitempty"`
	URL    string `json:"url,omitempty"`
}

// Manifest — содержимое release.json.
type Manifest struct {
	Version         string `json:"version"`
	Channel         string `json:"channel"`
	ProtocolVersion int    `json:"protocol_version"`
	GeneratedAt     string `json:"generated_at,omitempty"`
	Files           []File `json:"files"`
}

// LoadManifest разбирает и валидирует release.json.
func LoadManifest(data []byte) (*Manifest, error) {
	var manifest Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("assets: разбор release.json: %w", err)
	}
	if err := manifest.Validate(); err != nil {
		return nil, err
	}
	return &manifest, nil
}

// Validate проверяет обязательные поля и имена файлов.
func (m *Manifest) Validate() error {
	if strings.TrimSpace(m.Version) == "" {
		return fmt.Errorf("assets: в release.json нет version")
	}
	if len(m.Files) == 0 {
		return fmt.Errorf("assets: в release.json нет files")
	}
	seen := make(map[string]struct{}, len(m.Files))
	for i := range m.Files {
		file := &m.Files[i]
		if file.Name == "" {
			return fmt.Errorf("assets: files[%d].name пуст", i)
		}
		if strings.ContainsAny(file.Name, `/\`) || strings.Contains(file.Name, "..") {
			return fmt.Errorf("assets: недопустимое имя файла: %s", file.Name)
		}
		if _, ok := seen[file.Name]; ok {
			return fmt.Errorf("assets: повторяющееся имя файла: %s", file.Name)
		}
		seen[file.Name] = struct{}{}
		if !sha256Pattern.MatchString(file.SHA256) {
			return fmt.Errorf("assets: неверный sha256 для %s", file.Name)
		}
		switch file.Arch {
		case "amd64", "arm64", "any":
		default:
			return fmt.Errorf("assets: неизвестная архитектура %q для %s", file.Arch, file.Name)
		}
		if file.Size < 0 {
			return fmt.Errorf("assets: отрицательный размер для %s", file.Name)
		}
	}
	return nil
}

// FileByName возвращает файл по точному имени.
func (m *Manifest) FileByName(name string) (File, bool) {
	for _, file := range m.Files {
		if file.Name == name {
			return file, true
		}
	}
	return File{}, false
}

// FindForArch выбирает файл по префиксу имени и архитектуре.
// Файлы с arch=any подходят для любой архитектуры.
func (m *Manifest) FindForArch(prefix, arch string) (File, error) {
	for _, file := range m.Files {
		if !strings.HasPrefix(file.Name, prefix) {
			continue
		}
		if file.Arch == arch || file.Arch == "any" {
			return file, nil
		}
	}
	return File{}, fmt.Errorf("assets: нет файла %s* для архитектуры %s", prefix, arch)
}

// ResolveURL возвращает абсолютный URL файла относительно базового адреса.
func (f File) ResolveURL(base string) (string, error) {
	if f.URL != "" {
		if parsed, err := url.Parse(f.URL); err == nil && parsed.IsAbs() {
			return f.URL, nil
		}
		baseURL, err := url.Parse(strings.TrimRight(base, "/") + "/")
		if err != nil {
			return "", fmt.Errorf("assets: базовый URL: %w", err)
		}
		ref, err := url.Parse(f.URL)
		if err != nil {
			return "", fmt.Errorf("assets: URL файла %s: %w", f.Name, err)
		}
		return baseURL.ResolveReference(ref).String(), nil
	}
	return strings.TrimRight(base, "/") + "/" + url.PathEscape(f.Name), nil
}
