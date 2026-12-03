// SPDX-License-Identifier: AGPL-3.0-only

// Package runner выполняет удалённые команды с потоковым логом,
// маскированием секретов и разбором маркеров прогресса.
package runner

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/DWW2026/tgpwa-server/installer/core/sshx"
	"github.com/DWW2026/tgpwa-server/installer/core/steps"
)

// LineWriter собирает байты в строки и вызывает callback.
type LineWriter struct {
	mu  sync.Mutex
	buf []byte
	cb  func(string)
}

// NewLineWriter создаёт writer с callback на каждую строку.
func NewLineWriter(cb func(string)) *LineWriter {
	return &LineWriter{cb: cb}
}

func (w *LineWriter) Write(p []byte) (int, error) {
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
		w.emit(line)
	}
	return len(p), nil
}

// Flush отдаёт незавершённую строку.
func (w *LineWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.buf) > 0 {
		w.emit(string(w.buf))
		w.buf = nil
	}
}

func (w *LineWriter) emit(line string) {
	if w.cb != nil {
		w.cb(strings.TrimRight(line, "\r"))
	}
}

// Runner — обёртка для запуска команд на VPS.
type Runner struct {
	Client  *sshx.Client
	Masker  *steps.Masker
	Tracker *steps.Tracker
	Out     io.Writer
	OnLine  func(string)
}

func (r *Runner) handle(line string) {
	if r.Masker != nil {
		line = r.Masker.Mask(line)
	}
	if r.Tracker != nil {
		if event, ok := steps.ParseLine(line); ok {
			r.Tracker.Apply(event)
		}
	}
	if r.OnLine != nil {
		r.OnLine(line)
	}
	if r.Out != nil {
		_, _ = io.WriteString(r.Out, line+"\n")
	}
}

// Run выполняет команду, опционально через sudo -n.
func (r *Runner) Run(ctx context.Context, command string, sudo bool) error {
	if r.Client == nil {
		return fmt.Errorf("runner: нет SSH-клиента")
	}
	out := NewLineWriter(r.handle)
	errOut := NewLineWriter(r.handle)
	var err error
	if sudo {
		err = r.Client.RunSudo(ctx, command, out, errOut)
	} else {
		err = r.Client.Run(ctx, command, out, errOut)
	}
	out.Flush()
	errOut.Flush()
	return err
}

// RunScript запускает bash-скрипт с аргументами.
func (r *Runner) RunScript(ctx context.Context, script string, args []string, sudo bool) error {
	command := "bash " + sshx.Quote(script)
	for _, arg := range args {
		command += " " + sshx.Quote(arg)
	}
	return r.Run(ctx, command, sudo)
}

// Output выполняет команду без стриминга и возвращает stdout.
func (r *Runner) Output(ctx context.Context, command string, sudo bool) (string, error) {
	if sudo {
		return r.Client.Output(ctx, "sudo -n -- "+command)
	}
	return r.Client.Output(ctx, command)
}

// TempDir создаёт временный каталог на VPS.
func (r *Runner) TempDir(ctx context.Context) (string, error) {
	dir, err := r.Output(ctx, "mktemp -d /tmp/tgpwa-installer.XXXXXX", false)
	if err != nil {
		return "", fmt.Errorf("runner: mktemp: %w", err)
	}
	if dir == "" || !strings.HasPrefix(dir, "/tmp/") {
		return "", fmt.Errorf("runner: неожиданный временный каталог: %q", dir)
	}
	return dir, nil
}
