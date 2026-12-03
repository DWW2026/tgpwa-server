// SPDX-License-Identifier: AGPL-3.0-only

package steps

import (
	"strings"
	"testing"
)

func TestParseLine(t *testing.T) {
	event, ok := ParseLine("TGPWA_STEP preflight begin проверка")
	if !ok || event.Kind != KindStep || event.Step != "preflight" || event.Status != "begin" || event.Message != "проверка" {
		t.Fatalf("step: %+v %v", event, ok)
	}
	event, ok = ParseLine("TGPWA_PROGRESS 42 загрузка")
	if !ok || event.Kind != KindProgress || event.Percent != 42 || event.Message != "загрузка" {
		t.Fatalf("progress: %+v %v", event, ok)
	}
	if _, ok := ParseLine("обычная строка лога"); ok {
		t.Fatal("обычная строка не должна быть маркером")
	}
	if _, ok := ParseLine("TGPWA_PROGRESS nope"); ok {
		t.Fatal("нечисловой процент не должен разбираться")
	}
}

func TestTrackerFeed(t *testing.T) {
	input := strings.Join([]string{
		"log line",
		"TGPWA_STEP preflight begin",
		"TGPWA_PROGRESS 10 preflight",
		"TGPWA_STEP preflight ok",
		"TGPWA_PROGRESS 100 done",
	}, "\n")
	tracker := NewTracker()
	var lines []string
	if err := tracker.Feed(strings.NewReader(input), func(line string) { lines = append(lines, line) }); err != nil {
		t.Fatal(err)
	}
	if len(lines) != 5 {
		t.Fatalf("lines=%d", len(lines))
	}
	snapshot := tracker.Snapshot()
	if snapshot.Percent != 100 || snapshot.Current != "done" {
		t.Fatalf("snapshot: %+v", snapshot)
	}
	if len(snapshot.Steps) != 1 || snapshot.Steps[0].Status != "ok" {
		t.Fatalf("steps: %+v", snapshot.Steps)
	}
}

func TestMasker(t *testing.T) {
	masker := NewMasker("secret", "longer-secret")
	text := masker.Mask("value=secret other=longer-secret")
	if strings.Contains(text, "secret") {
		t.Fatalf("секрет не замаскирован: %s", text)
	}
	if text != "value=*** other=***" {
		t.Fatalf("mask=%q", text)
	}
	masker.Add("third")
	if got := masker.Mask("third"); got != "***" {
		t.Fatalf("mask after add=%q", got)
	}
}
