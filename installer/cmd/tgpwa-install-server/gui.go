// SPDX-License-Identifier: AGPL-3.0-only
//go:build gui

package main

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"github.com/DWW2026/tgpwa-server/installer/core/sshx"
	"github.com/DWW2026/tgpwa-server/installer/core/steps"
	"github.com/DWW2026/tgpwa-server/installer/internal/serverinstall"
)

func init() {
	runGUI = runFyneGUI
}

type guiWriter struct {
	mu  sync.Mutex
	buf []byte
	cb  func(string)
}

func (w *guiWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		index := strings.IndexByte(string(w.buf), '\n')
		if index < 0 {
			break
		}
		line := string(w.buf[:index])
		w.buf = w.buf[index+1:]
		w.cb(strings.TrimRight(line, "\r"))
	}
	return len(p), nil
}

func runFyneGUI() error {
	application := app.NewWithID("ru.tgpwa.install-server")
	window := application.NewWindow("TGPWA — установка пользовательского VPS")
	window.Resize(fyne.NewSize(980, 760))

	host := widget.NewEntry()
	host.SetPlaceHolder("203.0.113.10 или vps.example.com")
	port := widget.NewEntry()
	port.SetText("22")
	user := widget.NewEntry()
	user.SetText("root")
	keyFile := widget.NewEntry()
	keyFile.SetPlaceHolder("/home/user/.ssh/id_ed25519")
	keyPass := widget.NewPasswordEntry()
	sshPassword := widget.NewPasswordEntry()
	useAgent := widget.NewCheck("использовать ssh-agent", nil)
	hostKey := widget.NewEntry()
	hostKey.SetPlaceHolder("SHA256:...")
	acceptHostKey := widget.NewCheck("принять неизвестный host key (TOFU)", nil)

	localDir := widget.NewEntry()
	localDir.SetPlaceHolder("/home/user/tgpwa-server или пусто для релиза")
	version := widget.NewEntry()
	version.SetPlaceHolder("0.1.0 или пусто для latest")
	manifestURL := widget.NewEntry()
	manifestURL.SetPlaceHolder("URL release.json (необязательно)")
	minisign := widget.NewEntry()
	minisign.SetPlaceHolder("публичный minisign-ключ или файл")

	mode := widget.NewSelect([]string{"install", "upgrade", "uninstall"}, nil)
	mode.SetSelected("install")
	domain := widget.NewEntry()
	domain.SetPlaceHolder("tg.example.com")
	email := widget.NewEntry()
	email.SetPlaceHolder("admin@example.com")
	licenseURL := widget.NewEntry()
	licenseURL.SetPlaceHolder("https://lic.example.com:8443")
	licenseCA := widget.NewEntry()
	licenseCA.SetPlaceHolder("/etc/tgpwa/license-ca.pem")
	licenseSPKI := widget.NewEntry()
	rootPubKey := widget.NewEntry()
	telegramID := widget.NewEntry()
	phoneHash := widget.NewEntry()
	apiMode := widget.NewSelect([]string{"default", "custom"}, nil)
	apiMode.SetSelected("default")
	apiID := widget.NewEntry()
	apiHash := widget.NewPasswordEntry()
	pwaPassword := widget.NewPasswordEntry()
	p12Password := widget.NewPasswordEntry()
	clientName := widget.NewEntry()
	clientName.SetText("phone")
	noCaddy := widget.NewCheck("не настраивать Caddy", nil)
	doctor := widget.NewCheck("запустить tgpwa-doctor после установки", nil)

	logEntry := widget.NewMultiLineEntry()
	logEntry.Wrapping = fyne.TextWrapWord
	logEntry.SetPlaceHolder("лог установки")
	logScroll := container.NewScroll(logEntry)
	logScroll.SetMinSize(fyne.NewSize(900, 220))
	progress := widget.NewProgressBar()
	status := widget.NewLabel("Готово к запуску")
	runButton := widget.NewButton("Запустить", nil)
	checkButton := widget.NewButton("Проверить SSH", nil)

	var trackerMu sync.Mutex
	tracker := steps.NewTracker()

	appendLog := func(line string) {
		fyne.Do(func() {
			text := logEntry.Text
			if text != "" {
				text += "\n"
			}
			text += line
			lines := strings.Split(text, "\n")
			if len(lines) > 4000 {
				text = strings.Join(lines[len(lines)-4000:], "\n")
			}
			logEntry.SetText(text)
			logEntry.CursorRow = strings.Count(text, "\n")
		})
	}

	writer := &guiWriter{cb: func(line string) {
		if event, ok := steps.ParseLine(line); ok {
			trackerMu.Lock()
			tracker.Apply(event)
			snapshot := tracker.Snapshot()
			trackerMu.Unlock()
			fyne.Do(func() {
				progress.SetValue(float64(snapshot.Percent) / 100)
				if snapshot.Current != "" {
					status.SetText(snapshot.Current)
				}
			})
		}
		appendLog(line)
	}}

	buildConfig := func() serverinstall.Config {
		portValue, _ := strconv.Atoi(strings.TrimSpace(port.Text))
		cfg := serverinstall.Config{
			SSH: sshx.Config{
				Host:              strings.TrimSpace(host.Text),
				Port:              portValue,
				User:              strings.TrimSpace(user.Text),
				PinnedFingerprint: strings.TrimSpace(hostKey.Text),
				Auth: sshx.Auth{
					KeyFile:       strings.TrimSpace(keyFile.Text),
					KeyPassphrase: keyPass.Text,
					Password:      sshPassword.Text,
					UseAgent:      useAgent.Checked,
				},
			},
			Mode:           serverinstall.Mode(mode.Selected),
			AcceptHostKey:  acceptHostKey.Checked,
			LocalDir:       strings.TrimSpace(localDir.Text),
			ManifestURL:    strings.TrimSpace(manifestURL.Text),
			Version:        strings.TrimSpace(version.Text),
			MinisignPubKey: strings.TrimSpace(minisign.Text),
			Domain:         strings.TrimSpace(domain.Text),
			Email:          strings.TrimSpace(email.Text),
			LicenseURL:     strings.TrimSpace(licenseURL.Text),
			LicenseCA:      strings.TrimSpace(licenseCA.Text),
			LicenseSPKI:    strings.TrimSpace(licenseSPKI.Text),
			RootPubKey:     strings.TrimSpace(rootPubKey.Text),
			TelegramID:     strings.TrimSpace(telegramID.Text),
			PhoneHash:      strings.TrimSpace(phoneHash.Text),
			APIMode:        apiMode.Selected,
			APIID:          strings.TrimSpace(apiID.Text),
			APIHash:        apiHash.Text,
			ClientName:     strings.TrimSpace(clientName.Text),
			PWAPassword:    pwaPassword.Text,
			P12Password:    p12Password.Text,
			NoCaddy:        noCaddy.Checked,
			Doctor:         doctor.Checked,
			Out:            writer,
		}
		if cfg.Version != "" {
			cfg.Version = strings.TrimPrefix(cfg.Version, "v")
		}
		return cfg
	}

	checkButton.OnTapped = func() {
		cfg := buildConfig()
		checkButton.Disable()
		status.SetText("проверка SSH")
		go func() {
			ctx := context.Background()
			cfg.SSH.OnUnknownHost = func(host, fingerprint string) error {
				if cfg.AcceptHostKey {
					return nil
				}
				return fmt.Errorf("host key %s: %s", host, fingerprint)
			}
			client, err := sshx.Dial(ctx, cfg.SSH)
			if err != nil {
				fyne.Do(func() {
					checkButton.Enable()
					status.SetText("ошибка SSH")
					dialog.ShowError(err, window)
				})
				return
			}
			defer client.Close()
			info, err := client.Detect(ctx)
			sudoErr := client.CheckSudo(ctx)
			fyne.Do(func() {
				checkButton.Enable()
				if err != nil {
					status.SetText("ошибка проверки")
					dialog.ShowError(err, window)
					return
				}
				sudo := "доступен"
				if sudoErr != nil {
					sudo = "недоступен: " + sudoErr.Error()
				}
				status.SetText("SSH OK")
				dialog.ShowInformation("Проверка SSH",
					fmt.Sprintf("host key: %s\nОС: %s %s\nархитектура: %s\nsystemd: %v\nsudo: %s",
						client.Fingerprint(), info.OS, info.Kernel, info.Arch, info.Systemd, sudo), window)
			})
		}()
	}

	runButton.OnTapped = func() {
		cfg := buildConfig()
		runButton.Disable()
		checkButton.Disable()
		progress.SetValue(0)
		status.SetText("запуск")
		go func() {
			err := serverinstall.Run(context.Background(), cfg)
			fyne.Do(func() {
				runButton.Enable()
				checkButton.Enable()
				if err != nil {
					status.SetText("ошибка")
					dialog.ShowError(err, window)
					return
				}
				progress.SetValue(1)
				status.SetText("готово")
				dialog.ShowInformation("Установка завершена", "Сервер установлен. Проверьте лог и итоговые пароли.", window)
			})
		}()
	}

	connectionTab := container.NewVBox(
		widget.NewLabelWithStyle("SSH-подключение", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		widget.NewForm(
			widget.NewFormItem("Адрес VPS", host),
			widget.NewFormItem("Порт", port),
			widget.NewFormItem("Пользователь", user),
			widget.NewFormItem("Ключ", keyFile),
			widget.NewFormItem("Пароль ключа", keyPass),
			widget.NewFormItem("Пароль SSH", sshPassword),
			widget.NewFormItem("ssh-agent", useAgent),
			widget.NewFormItem("Host key", hostKey),
			widget.NewFormItem("TOFU", acceptHostKey),
		),
	)

	sourceTab := container.NewVBox(
		widget.NewLabelWithStyle("Источник артефактов", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		widget.NewForm(
			widget.NewFormItem("Локальный каталог", localDir),
			widget.NewFormItem("Версия релиза", version),
			widget.NewFormItem("URL release.json", manifestURL),
			widget.NewFormItem("minisign pubkey", minisign),
		),
	)

	paramsTab := container.NewVBox(
		widget.NewLabelWithStyle("Параметры инстанса", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		widget.NewForm(
			widget.NewFormItem("Режим", mode),
			widget.NewFormItem("Домен", domain),
			widget.NewFormItem("Email", email),
			widget.NewFormItem("License URL", licenseURL),
			widget.NewFormItem("License CA", licenseCA),
			widget.NewFormItem("License SPKI", licenseSPKI),
			widget.NewFormItem("Root pubkey", rootPubKey),
			widget.NewFormItem("Telegram ID", telegramID),
			widget.NewFormItem("phone_hash", phoneHash),
			widget.NewFormItem("api mode", apiMode),
			widget.NewFormItem("api_id", apiID),
			widget.NewFormItem("api_hash", apiHash),
			widget.NewFormItem("Пароль PWA", pwaPassword),
			widget.NewFormItem("Пароль P12", p12Password),
			widget.NewFormItem("Имя клиента", clientName),
			widget.NewFormItem("Caddy", noCaddy),
			widget.NewFormItem("Диагностика", doctor),
		),
	)

	tabs := container.NewAppTabs(
		container.NewTabItem("Подключение", container.NewScroll(connectionTab)),
		container.NewTabItem("Источник", container.NewScroll(sourceTab)),
		container.NewTabItem("Параметры", container.NewScroll(paramsTab)),
	)

	footer := container.NewVBox(
		container.NewHBox(checkButton, runButton),
		progress,
		status,
		widget.NewLabelWithStyle("Лог", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		logScroll,
	)

	window.SetContent(container.NewBorder(nil, footer, nil, nil, tabs))

	// Headless smoke-режим: под xvfb окно и все виджеты создаются, Fyne
	// инициализируется, а затем приложение корректно завершается. Это
	// проверяет сборку с -tags gui без ручного участия оператора.
	if os.Getenv("TGPWA_GUI_SMOKE") != "" {
		time.AfterFunc(1500*time.Millisecond, application.Quit)
	}

	window.ShowAndRun()
	return nil
}
