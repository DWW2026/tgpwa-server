// SPDX-License-Identifier: AGPL-3.0-only

// Package steps разбирает машиночитаемые маркеры установщиков
// TGPWA_STEP и TGPWA_PROGRESS и ведёт состояние шагов.
package steps

import (
	"bufio"
	"io"
	"strconv"
	"strings"
	"sync"
)

// Kind — тип события прогресса.
type Kind string

const (
	// KindStep — событие TGPWA_STEP.
	KindStep Kind = "step"
	// KindProgress — событие TGPWA_PROGRESS.
	KindProgress Kind = "progress"
)

// Event — разобранная строка прогресса.
type Event struct {
	Kind    Kind
	Step    string
	Status  string
	Message string
	Percent int
	Raw     string
}

// ParseLine разбирает одну строку. Вторая величина — true, если строка
// является маркером прогресса.
func ParseLine(line string) (Event, bool) {
	line = strings.TrimRight(line, "\r\n")
	switch {
	case strings.HasPrefix(line, "TGPWA_STEP "):
		rest := strings.TrimPrefix(line, "TGPWA_STEP ")
		fields := strings.SplitN(rest, " ", 3)
		if len(fields) < 2 {
			return Event{}, false
		}
		event := Event{Kind: KindStep, Step: fields[0], Status: fields[1], Raw: line}
		if len(fields) == 3 {
			event.Message = fields[2]
		}
		return event, true
	case strings.HasPrefix(line, "TGPWA_PROGRESS "):
		rest := strings.TrimPrefix(line, "TGPWA_PROGRESS ")
		fields := strings.SplitN(rest, " ", 2)
		if len(fields) == 0 {
			return Event{}, false
		}
		percent, err := strconv.Atoi(fields[0])
		if err != nil {
			return Event{}, false
		}
		if percent < 0 {
			percent = 0
		}
		if percent > 100 {
			percent = 100
		}
		event := Event{Kind: KindProgress, Percent: percent, Raw: line}
		if len(fields) == 2 {
			event.Message = fields[1]
		}
		return event, true
	default:
		return Event{}, false
	}
}

// StepState — состояние одного шага.
type StepState struct {
	ID      string
	Status  string
	Message string
}

// Snapshot — снимок состояния для UI.
type Snapshot struct {
	Steps   []StepState
	Percent int
	Current string
}

// Tracker собирает события в состояние шагов.
type Tracker struct {
	mu      sync.Mutex
	steps   map[string]*StepState
	order   []string
	percent int
	current string
}

// NewTracker создаёт пустой трекер.
func NewTracker() *Tracker {
	return &Tracker{steps: make(map[string]*StepState)}
}

// Apply применяет событие.
func (t *Tracker) Apply(event Event) {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch event.Kind {
	case KindStep:
		state, ok := t.steps[event.Step]
		if !ok {
			state = &StepState{ID: event.Step}
			t.steps[event.Step] = state
			t.order = append(t.order, event.Step)
		}
		state.Status = event.Status
		if event.Message != "" {
			state.Message = event.Message
		}
		if event.Status == "begin" {
			t.current = event.Step
		}
	case KindProgress:
		t.percent = event.Percent
		if event.Message != "" {
			t.current = event.Message
		}
	}
}

// Snapshot возвращает копию состояния.
func (t *Tracker) Snapshot() Snapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	snapshot := Snapshot{Percent: t.percent, Current: t.current}
	for _, id := range t.order {
		if state, ok := t.steps[id]; ok {
			snapshot.Steps = append(snapshot.Steps, *state)
		}
	}
	return snapshot
}

// Feed читает строки, применяет маркеры и передаёт каждую строку в onLine.
// Не-маркерные строки не меняют состояние, но тоже передаются в onLine.
func (t *Tracker) Feed(reader io.Reader, onLine func(string)) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if event, ok := ParseLine(line); ok {
			t.Apply(event)
		}
		if onLine != nil {
			onLine(line)
		}
	}
	return scanner.Err()
}
