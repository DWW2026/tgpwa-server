// SPDX-License-Identifier: AGPL-3.0-only

// Package profile хранит профили серверов без секретов.
package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Profile — сохранённые параметры подключения к VPS.
// Пароли, ключи и токены здесь не хранятся.
type Profile struct {
	Name        string    `json:"name"`
	Host        string    `json:"host"`
	Port        int       `json:"port"`
	User        string    `json:"user"`
	KeyFile     string    `json:"key_file,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	Source      string    `json:"source,omitempty"`
	Version     string    `json:"version,omitempty"`
	Arch        string    `json:"arch,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Validate проверяет обязательные поля профиля.
func (p *Profile) Validate() error {
	if p.Name == "" {
		return errors.New("profile: пустое имя")
	}
	if p.Host == "" {
		return errors.New("profile: пустой host")
	}
	if p.User == "" {
		return errors.New("profile: пустой user")
	}
	if p.Port < 0 || p.Port > 65535 {
		return fmt.Errorf("profile: неверный порт %d", p.Port)
	}
	if p.Port == 0 {
		p.Port = 22
	}
	if p.Arch != "" && p.Arch != "amd64" && p.Arch != "arm64" {
		return fmt.Errorf("profile: неизвестная архитектура %q", p.Arch)
	}
	return nil
}

// Store — файловое хранилище профилей.
type Store struct {
	mu       sync.Mutex
	path     string
	profiles []Profile
}

type diskFormat struct {
	Profiles []Profile `json:"profiles"`
}

// DefaultPath возвращает путь профилей в каталоге конфигурации пользователя.
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("profile: каталог конфигурации: %w", err)
	}
	return filepath.Join(dir, "tgpwa", "installers", "profiles.json"), nil
}

// New создаёт пустое хранилище по пути path.
func New(path string) *Store {
	return &Store{path: path}
}

// Load читает профили; отсутствующий файл считается пустым хранилищем.
func Load(path string) (*Store, error) {
	store := New(path)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return store, nil
		}
		return nil, fmt.Errorf("profile: чтение %s: %w", path, err)
	}
	var disk diskFormat
	if err := json.Unmarshal(data, &disk); err != nil {
		return nil, fmt.Errorf("profile: разбор %s: %w", path, err)
	}
	for i := range disk.Profiles {
		if err := disk.Profiles[i].Validate(); err != nil {
			return nil, err
		}
	}
	store.profiles = disk.Profiles
	return store, nil
}

// Path возвращает путь хранилища.
func (s *Store) Path() string { return s.path }

// List возвращает копию профилей, отсортированную по имени.
func (s *Store) List() []Profile {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]Profile(nil), s.profiles...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Get ищет профиль по имени.
func (s *Store) Get(name string) (Profile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, profile := range s.profiles {
		if profile.Name == name {
			return profile, true
		}
	}
	return Profile{}, false
}

// Upsert добавляет или обновляет профиль и сохраняет файл.
func (s *Store) Upsert(profile Profile) error {
	if err := profile.Validate(); err != nil {
		return err
	}
	profile.UpdatedAt = time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.profiles {
		if s.profiles[i].Name == profile.Name {
			s.profiles[i] = profile
			return s.saveLocked()
		}
	}
	s.profiles = append(s.profiles, profile)
	return s.saveLocked()
}

// Delete удаляет профиль по имени.
func (s *Store) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.profiles[:0]
	for _, profile := range s.profiles {
		if profile.Name != name {
			out = append(out, profile)
		}
	}
	s.profiles = out
	return s.saveLocked()
}

// Save записывает профили на диск.
func (s *Store) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("profile: каталог: %w", err)
	}
	data, err := json.MarshalIndent(diskFormat{Profiles: s.profiles}, "", "  ")
	if err != nil {
		return fmt.Errorf("profile: сериализация: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".profiles-*.tmp")
	if err != nil {
		return fmt.Errorf("profile: временный файл: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("profile: права: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("profile: запись: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("profile: sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("profile: закрытие: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("profile: переименование: %w", err)
	}
	return nil
}
