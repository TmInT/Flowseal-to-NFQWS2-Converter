package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPreviewResolvesBatFilename — GUI передаёт имя файла из списка,
// конвертер должен сам склеивать его с папкой Flowseal.
func TestPreviewResolvesBatFilename(t *testing.T) {
	a := NewApp()
	res, err := a.Preview(ConvertOpts{
		Dir:   `../testdata/flowseal`,
		Bat:   "general (ALT11).bat", // только имя, как в GUI-списке
		Iface: "eth3",
		GF:    "all",
	})
	if err != nil {
		t.Fatalf("Preview: %v", err)
	}
	if !strings.Contains(res.Conf, "NFQWS_ARGS_QUIC") {
		t.Fatalf("конфиг без NFQWS_ARGS_QUIC")
	}
	if !strings.Contains(res.Conf, "active_discord_udp") {
		t.Fatalf("конфиг без активного discord-фейка")
	}
}

// TestListBatsSkipsService — service*.bat в списке стратегий показываться
// не должен: это менеджер службы, а не стратегия обхода.
func TestListBatsSkipsService(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"service.bat", "general.bat", "general (ALT11).bat", "SERVICE.BAT"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("@echo off\r\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := NewApp().ListBats(dir)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, "|") != "general (ALT11).bat|general.bat" {
		t.Errorf("ListBats = %v", got)
	}
}

// Пустое поле «Интерфейс» — это «авто»: для конвертации/экспорта без роутера
// подставляется запасной eth3 (на деплое значение заменит определённый
// по маршруту роутера). Пробелы по краям убираются.
func TestIfaceFallback(t *testing.T) {
	a := NewApp()
	if o := a.toOpts(ConvertOpts{Dir: "../testdata/flowseal", GF: "disabled"}, "out"); o.Interface != "eth3" {
		t.Fatalf("пустой iface = %q, нужен запасной eth3", o.Interface)
	}
	if o := a.toOpts(ConvertOpts{Iface: "  ppp0 ", GF: "disabled"}, "out"); o.Interface != "ppp0" {
		t.Fatalf("iface не обрезан: %q", o.Interface)
	}
	if o := a.toOpts(ConvertOpts{Iface: "eth2.4", GF: "disabled"}, "out"); o.Interface != "eth2.4" {
		t.Fatalf("явно заданный iface потерян: %q", o.Interface)
	}
}

// Галка «как в Flowseal» (YTWSExact) передаётся конвертеру только при включённом
// режиме YouTube WS; при disabled и без режима она ни на что не влияет.
// В конфиге: обычный режим — wssize scale=6, «как в Flowseal» — scale=1.
func TestYTWSExactOption(t *testing.T) {
	a := NewApp()
	base := ConvertOpts{Dir: "../testdata/flowseal2", Bat: "general (ALT11).bat", Iface: "eth3", GF: "disabled", Zapret: "2"}
	for _, c := range []struct {
		ytws   string
		exact  bool
		wScale string
	}{
		{"ws-disorder", false, "wsize=1:scale=6"},
		{"WS-Disorder", true, "wsize=1:scale=1"},
		{"disabled", true, ""},
		{"", false, "wsize=1:scale=6"}, // пустой режим = ws-disorder, как у Flowseal
	} {
		o := base
		o.YTWS, o.YTWSExact = c.ytws, c.exact
		opts := a.toOpts(o, "out")
		wantExact := c.exact && c.ytws != "" && strings.ToLower(c.ytws) != "disabled"
		if opts.YoutubeWSExact != wantExact || opts.YoutubeWS != strings.ToLower(c.ytws) {
			t.Errorf("ytws=%q exact=%v: передано YoutubeWS=%q YoutubeWSExact=%v", c.ytws, c.exact, opts.YoutubeWS, opts.YoutubeWSExact)
		}
		res, err := a.Preview(o)
		if err != nil {
			t.Fatalf("ytws=%q: %v", c.ytws, err)
		}
		if c.wScale == "" {
			if strings.Contains(res.Conf, "wssize") {
				t.Errorf("ytws=%q: в конфиге есть wssize", c.ytws)
			}
			continue
		}
		if !strings.Contains(res.Conf, "--lua-desync=wssize:"+c.wScale) {
			t.Errorf("ytws=%q exact=%v: в конфиге нет wssize %s", c.ytws, c.exact, c.wScale)
		}
	}
}

// Окно перехвата (раздел 2): недопустимое значение отвергается до любых действий —
// ни конвертации, ни подключения к роутеру; допустимое проходит проверку, и дело
// доходит только до SSH-подключения (порт 1 на localhost ничего не слушает).
func TestWindowValidatedBeforeSSH(t *testing.T) {
	a := NewApp()
	r := Router{Host: "127.0.0.1", Port: 1, User: "root"}
	opts := ConvertOpts{Dir: "../testdata/flowseal", Bat: "general (ALT11).bat", Iface: "eth3"}
	for _, w := range []string{"abc", "0", "1001", "64; rm -rf /"} {
		if _, err := a.DeploySSH(opts, r, false, w); err == nil || !strings.Contains(err.Error(), "окно перехвата") {
			t.Errorf("DeploySSH(window=%q): ожидалась ошибка значения, получено %v", w, err)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nfqws2.conf"), []byte("# Converted by F2N\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := a.DeployFromFolder(r, dir, true, "5000"); err == nil || !strings.Contains(err.Error(), "окно перехвата") {
		t.Errorf("DeployFromFolder(window=5000): ожидалась ошибка значения, получено %v", err)
	}
	for _, w := range []string{"", "64", "120"} {
		if _, err := a.DeployFromFolder(r, dir, true, w); err == nil || strings.Contains(err.Error(), "окно перехвата") {
			t.Errorf("DeployFromFolder(window=%q): значение не должно отвергаться, получено %v", w, err)
		}
	}
}
