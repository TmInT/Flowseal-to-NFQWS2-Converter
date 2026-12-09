package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Сравнение версий: числовое по сегментам, строго больше.
func TestNewerVersion(t *testing.T) {
	cases := []struct {
		latest, current string
		want            bool
	}{
		{"2.0.4", "2.0.3", true},
		{"2.1", "2.0.9", true},    // короткая версия дополняется нулями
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
	write("f2n-gui.exe.new.part")
	write("f2n.exe.new.part")
	write("f2n-gui.exe")
	write("f2n.exe")
	write("backups-не-трогать.txt")

	cleanupStaleUpdateFiles(dir)

	for _, n := range []string{"f2n-gui.exe~", "f2n.exe~", "f2n-gui.exe.new", "f2n.exe.new", "f2n-gui.exe.new.part", "f2n.exe.new.part"} {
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

// Откаточные .old удаляются только в процессе после успешного обновления
// (маркер F2N_CLEAN_OLD от старого процесса перед exec); без маркера они
// остаются для ручного отката, рабочие файлы не трогаются.
func TestCleanupOldBackups(t *testing.T) {
	dir := t.TempDir()
	write := func(name string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("f2n-gui.exe.old")
	write("f2n.exe.old")
	write("f2n-gui.exe")
	write("f2n.exe")

	cleanupOldBackups(dir) // без маркера — ничего не удаляется
	for _, n := range []string{"f2n-gui.exe.old", "f2n.exe.old", "f2n-gui.exe", "f2n.exe"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Errorf("%s удалён без маркера F2N_CLEAN_OLD", n)
		}
	}

	t.Setenv("F2N_CLEAN_OLD", "1")
	cleanupOldBackups(dir)
	for _, n := range []string{"f2n-gui.exe.old", "f2n.exe.old"} {
		if _, err := os.Stat(filepath.Join(dir, n)); !os.IsNotExist(err) {
			t.Errorf("%s не удалён после успешного обновления", n)
		}
	}
	for _, n := range []string{"f2n-gui.exe", "f2n.exe"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Errorf("%s удалён ошибочно", n)
		}
	}
}

// Скачивалка: штатный путь кладёт точное содержимое в dst без .part и без
// «file already closed» (двойной close ломал обновление v2.0.4–v2.0.5 после
// полностью успешного скачивания).
func TestDownloadToSuccess(t *testing.T) {
	body := bytes.Repeat([]byte{0xAB}, 3*1024*1024) // несколько чтений из сети
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "f2n-gui.exe.new")
	var pct []string
	if err := downloadTo(context.Background(), srv.URL, dst, func(msg string) { pct = append(pct, msg) }); err != nil {
		t.Fatalf("downloadTo: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("dst не создан: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Errorf("содержимое не совпало: %d байт, want %d", len(got), len(body))
	}
	if _, err := os.Stat(dst + ".part"); !os.IsNotExist(err) {
		t.Errorf(".part остался после успешного скачивания")
	}
	if len(pct) == 0 || !strings.Contains(pct[len(pct)-1], "100%") {
		t.Errorf("прогресс без финальных 100%%: %v", pct)
	}
}

// Обрыв посреди потока: ошибка скачивания возвращается (не «already closed»),
// dst не создаётся.
func TestDownloadToTruncated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write(bytes.Repeat([]byte{0x01}, 100)) // оборвали, Content-Length не выполнен
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "f2n-gui.exe.new")
	if err := downloadTo(context.Background(), srv.URL, dst, nil); err == nil {
		t.Fatal("обрыв не обнаружен, обновление поставило бы битый файл")
	} else if strings.Contains(err.Error(), "already closed") {
		t.Errorf("ошибка double-close вместо скачивания: %v", err)
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Errorf("dst создан при оборванном скачивании")
	}
}
