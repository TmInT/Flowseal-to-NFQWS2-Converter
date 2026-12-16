package sshctl

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestParseWindow — пустая строка означает «не менять», пресеты проходят,
// всё остальное (мусор, ноль, выход за границы, попытка втянуть шелл-команду) — ошибка.
func TestParseWindow(t *testing.T) {
	for _, c := range []struct {
		in   string
		want int
		bad  bool
	}{
		{"", 0, false}, {"64", 64, false}, {"120", 120, false}, {" 400 ", 400, false}, {"1", 1, false}, {"1000", 1000, false},
		{"abc", 0, true}, {"0", 0, true}, {"1001", 0, true}, {"-5", 0, true}, {"1e3", 0, true}, {"12; rm -rf /", 0, true}, {"2>&1", 0, true},
	} {
		n, err := ParseWindow(c.in)
		if c.bad {
			if err == nil {
				t.Errorf("ParseWindow(%q): ожидалась ошибка, получено %d", c.in, n)
			}
			continue
		}
		if err != nil || n != c.want {
			t.Errorf("ParseWindow(%q) = %d, %v; ожидалось %d", c.in, n, err, c.want)
		}
	}
}

// TestWindowCmd — в команду подставляются только цифры: оба возможных места
// переменной, подавленная жалоба на отсутствующий common и успешный код выхода.
func TestWindowCmd(t *testing.T) {
	want := "sed -i 's/MAX_PKT_OUT_TCP=[0-9][0-9]*/MAX_PKT_OUT_TCP=250/' /opt/etc/init.d/S51nfqws2 /opt/etc/init.d/common 2>/dev/null; true"
	if got := WindowCmd(250); got != want {
		t.Errorf("WindowCmd(250) =\n%s\nожидалось\n%s", got, want)
	}
}

// TestWindowNote — строка журнала для трёх исходов: сменено, уже стоит, не удалось.
func TestWindowNote(t *testing.T) {
	if got := WindowNote("64", 120, nil); got != "Окно перехвата: 64 → 120 пакетов" {
		t.Errorf("сменено: %q", got)
	}
	if got := WindowNote("120", 120, nil); got != "Окно перехвата: 120 пакетов (уже стоит)" {
		t.Errorf("уже стоит: %q", got)
	}
	if got := WindowNote("", 120, errors.New("причина")); got != "Окно перехвата: НЕ изменено — причина" {
		t.Errorf("ошибка: %q", got)
	}
}

// TestWindowCommandsOnScratch — команды чтения и правки окна в том виде, в каком их
// собирает SetWindow, прогоняются локальным sh на черновых файлах: новая раскладка
// пакета (переменная в S51nfqws2, файла common нет) и старая (переменная в common).
func TestWindowCommandsOnScratch(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("нет sh — команды окна проверяются на роутере")
	}
	run := func(cmd string) (string, error) {
		out, err := exec.Command(sh, "-c", cmd).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	dir := t.TempDir()
	f1 := filepath.ToSlash(filepath.Join(dir, "S51nfqws2"))
	f2 := filepath.ToSlash(filepath.Join(dir, "common"))
	bak := filepath.ToSlash(filepath.Join(dir, "prev"))
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	// как SetWindow: страховочная копия + правка, затем синтаксис + значение
	apply := func(n int) (string, error) {
		if _, err := run("cp " + f1 + " " + bak + " && { " + windowSetCmd(f1, f2, n) + "; }"); err != nil {
			return "", err
		}
		return run("sh -n " + f1 + " && " + windowValueCmd(f1, f2))
	}

	// новая раскладка: local MAX_PKT_OUT_TCP в S51nfqws2, common отсутствует
	stock := "#!/bin/sh\nstart() {\n  local MAX_PKT_IN=15\n  local MAX_PKT_OUT_TCP=64\n  local MAX_PKT_OUT_UDP=15\n  iptables -m connbytes --connbytes 1:$MAX_PKT_OUT_TCP\n}\n"
	write(f1, stock)
	if v, err := run(windowValueCmd(f1, f2)); err != nil || v != "64" {
		t.Fatalf("чтение до правки = %q, %v; ожидалось 64", v, err)
	}
	if v, err := apply(300); err != nil || v != "300" {
		t.Fatalf("после установки 300 = %q, %v", v, err)
	}
	if want := strings.Replace(stock, "MAX_PKT_OUT_TCP=64", "MAX_PKT_OUT_TCP=300", 1); read(f1) != want {
		t.Errorf("S51nfqws2 изменился не только в строке окна:\n%s", read(f1))
	}
	if read(bak) != stock {
		t.Errorf("страховочная копия не равна прежней редакции")
	}
	if v, err := apply(120); err != nil || v != "120" {
		t.Fatalf("повторная установка 120 = %q, %v", v, err)
	}

	// старая раскладка: переменная в common, S51nfqws2 её не содержит
	s1 := "#!/bin/sh\n. /opt/etc/init.d/common\nstart() {\n  echo start\n}\n"
	s2 := "#!/bin/sh\n  MAX_PKT_IN=15\n  MAX_PKT_OUT_TCP=64\n  MAX_PKT_OUT_UDP=15\n"
	write(f1, s1)
	write(f2, s2)
	if v, err := run(windowValueCmd(f1, f2)); err != nil || v != "64" {
		t.Fatalf("старая раскладка, чтение = %q, %v; ожидалось 64", v, err)
	}
	if v, err := apply(200); err != nil || v != "200" {
		t.Fatalf("старая раскладка после установки 200 = %q, %v", v, err)
	}
	if read(f1) != s1 || read(f2) != strings.Replace(s2, "MAX_PKT_OUT_TCP=64", "MAX_PKT_OUT_TCP=200", 1) {
		t.Errorf("старая раскладка: правка затронула не то:\nS51nfqws2=%q\ncommon=%q", read(f1), read(f2))
	}

	// переменной нет нигде — «не найдено», ничего не меняется
	write(f1, "#!/bin/sh\nstart() {\n  echo start\n}\n")
	write(f2, "#!/bin/sh\n")
	if v, err := run(windowValueCmd(f1, f2)); err != nil || v != "" {
		t.Errorf("без переменной чтение = %q, %v; ожидалось пусто", v, err)
	}

	// битый скрипт проверка синтаксиса не пропускает
	write(f1, "#!/bin/sh\nstart() {\n  local X=1\n")
	if _, err := run("sh -n " + f1); err == nil {
		t.Errorf("sh -n не заметил ошибку синтаксиса")
	}
}
