package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Сравнение версий: числовое по сегментам, строго больше.
func TestNewerVersion(t *testing.T) {
	cases := []struct {
		latest, current string
		want            bool
	}{
		{"2.0.4", "2.0.3", true},
		{"2.1", "2.0.9", true},   // короткая версия дополняется нулями
		{"2.0.10", "2.0.9", true}, // не строковое сравнение
		{"2.0.3", "2.0.3", false},
		{"2.0.2", "2.0.3", false},
		{"", "2.0.3", false},
		{"abc", "2.0.3", false},
		{"2.0.x", "2.0.3", false},
	}
	for _, c := range cases {
		if got := newerVersion(c.latest, c.current); got != c.want {
			t.Errorf("newerVersion(%q, %q) = %v, want %v", c.latest, c.current, got, c.want)
		}
	}
}

// Замена файлов при обновлении: прежняя версия → .old, .new → рабочее имя,
// CLI подменяется, если присутствовал; мусор прошлых обновлений вычищается.
func TestApplyUpdateAndCleanup(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("f2n-gui.exe", "OLD GUI")
	write("f2n-gui.exe.new", "NEW GUI")
	write("f2n.exe", "OLD CLI")
	write("f2n.exe.new", "NEW CLI")
	// мусор прошлых обновлений — должен быть вычищен
	write("f2n-gui.exe~", "junk")
	write("f2n.exe.new.part", "junk")

	notes := applyUpdate(dir, true)
	if len(notes) != 0 {
		t.Errorf("заметки при чистой замене: %v", notes)
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return string(b)
	}
	if read("f2n-gui.exe") != "NEW GUI" {
		t.Errorf("f2n-gui.exe не заменён")
	}
	if read("f2n-gui.exe.old") != "OLD GUI" {
		t.Errorf(".old не сохранён для отката")
	}
	if read("f2n.exe") != "NEW CLI" {
		t.Errorf("f2n.exe не заменён")
	}
	if _, err := os.Stat(filepath.Join(dir, "f2n-gui.exe.new")); !os.IsNotExist(err) {
		t.Errorf(".new остался после замены")
	}

	// повторный прогон: .old перезаписывается новой прежней версией, мусор вычищается
	cleanupStaleUpdateFiles(dir)
	if _, err := os.Stat(filepath.Join(dir, "f2n-gui.exe.old")); err != nil {
		t.Errorf(".old не должен вычищаться (откат последней версии)")
	}
}

// cleanup удаляет только остатки обновлений, не трогая рабочие файлы.
func TestCleanupStaleUpdateFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("f2n-gui.exe~")
	write("f2n.exe~")
	write("f2n-gui.exe.new")
	write("f2n.exe.new")
	write("f2n-gui.exe")
	write("f2n.exe")
	write("backups-не-трогать.txt")

	cleanupStaleUpdateFiles(dir)

	for _, n := range []string{"f2n-gui.exe~", "f2n.exe~", "f2n-gui.exe.new", "f2n.exe.new"} {
		if _, err := os.Stat(filepath.Join(dir, n)); !os.IsNotExist(err) {
			t.Errorf("%s не удалён", n)
		}
	}
	for _, n := range []string{"f2n-gui.exe", "f2n.exe", "backups-не-трогать.txt"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Errorf("%s удалён ошибочно", n)
		}
	}
}
