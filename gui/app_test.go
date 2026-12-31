package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"f2n/internal/convert"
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

// Строка «ip_id»: по умолчанию zero из стратегии заменяется на rnd (для обеих
// линий Zapret); «как в стратегии» (zero) оставляет его на месте, прочие режимы
// меняют в конфиге ровно это. Список в селекторе страницы должен совпадать
// с режимами конвертера, иначе сохранённый выбор молча потеряется.
func TestIpIDOption(t *testing.T) {
	a := NewApp()
	for _, c := range []struct{ dir, bat, ver string }{
		{"../testdata/flowseal", "general (ALT11).bat", "1"},
		{"../testdata/flowseal2", "general (ALT11).bat", "2"},
	} {
		base := ConvertOpts{Dir: c.dir, Bat: c.bat, Iface: "eth3", GF: "disabled", Zapret: c.ver}
		asIs := base
		asIs.IpID = convert.AsIsIpID
		asisRes, err := a.Preview(asIs)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(asisRes.Conf, "ip_id=zero") == 0 {
			t.Fatalf("%s: в пресете нет ip_id=zero - проверять нечего", c.ver)
		}
		// без выбора - умолчание rnd, и оно же получается явным режимом
		def, err := a.Preview(base)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(def.Conf, "ip_id=zero") || strings.Count(def.Conf, "ip_id=rnd") != strings.Count(asisRes.Conf, "ip_id=zero") {
			t.Errorf("Zapret %s: по умолчанию ожидался ip_id=rnd на месте каждого ip_id=zero", c.ver)
		}
		for _, mode := range convert.IpIDModes() {
			o := base
			o.IpID = mode
			if got := a.toOpts(o, "out").IpID; got != mode {
				t.Errorf("toOpts: IpID=%q, want %q", got, mode)
			}
			res, err := a.Preview(o)
			if err != nil {
				t.Fatalf("Zapret %s, ip_id=%q: %v", c.ver, mode, err)
			}
			if mode == convert.DefaultIpID {
				if res.Conf != def.Conf {
					t.Errorf("Zapret %s: явный %s отличается от умолчания", c.ver, mode)
				}
				continue
			}
			want := strings.ReplaceAll(asisRes.Conf, "ip_id=zero", "ip_id="+mode)
			if mode == convert.AsIsIpID {
				want = asisRes.Conf
			}
			if res.Conf != want {
				t.Errorf("Zapret %s, ip_id=%q: конфиг отличается не только заменой ip_id=zero", c.ver, mode)
			}
		}
		o := base
		o.IpID = " Seq:IP_ID_Conn "
		if got := a.toOpts(o, "out").IpID; got != "seq:ip_id_conn" {
			t.Errorf("toOpts: IpID не нормализован: %q", got)
		}
		// неизвестный режим - ошибка конвертации, в конфиг он не попадает
		o.IpID = "asis"
		if _, err := a.Preview(o); err == nil || !strings.Contains(err.Error(), "неизвестный режим ip_id") {
			t.Errorf("Preview(ip_id=asis): ожидалась ошибка режима, получено %v", err)
		}
	}
}

// Список селектора #ipid в index.html = режимы конвертера в том же порядке;
// умолчание - первый вариант.
func TestIpIDSelectMatchesConverter(t *testing.T) {
	html, err := os.ReadFile("frontend/dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)<select id="ipid"[^>]*>(.*?)</select>`).FindStringSubmatch(string(html))
	if m == nil {
		t.Fatal("в index.html нет селектора #ipid")
	}
	var got []string
	for _, v := range regexp.MustCompile(`value="([^"]*)"`).FindAllStringSubmatch(m[1], -1) {
		got = append(got, v[1])
	}
	want := convert.IpIDModes()
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("селектор ip_id = %v, want %v", got, want)
	}
	if strings.Contains(m[1], "selected") {
		t.Errorf("в селекторе ip_id есть selected: умолчанием должен быть первый вариант (%s)", convert.DefaultIpID)
	}
	// строка выбора стоит после «Политика»; выбор уходит в конвертацию (opts),
	// установку (opts), сохранение настроек и тест стратегий
	page := string(html)
	pol := strings.Index(page, `<label>Политика</label>`)
	sel := strings.Index(page, `<select id="ipid"`)
	if pol < 0 || sel < pol {
		t.Errorf("селектор ip_id должен стоять после строки «Политика»")
	}
	if n := strings.Count(page, `ipid: $("ipid").value`); n != 3 {
		t.Errorf("ipid должен передаваться в opts(), saveSettings() и TestStrategies(): %d вхождений", n)
	}
	if !strings.Contains(page, `$("ipid").value = ["rnd", "seq:ip_id_conn", "seq", "none", "zero"].includes(settings.ipid) ? settings.ipid : "rnd"`) {
		t.Errorf("loadSettings не восстанавливает выбор ip_id (неизвестное значение должно давать умолчание rnd)")
	}
	// неизвестный режим останавливает установку до подключения к роутеру
	// (порт 1 на localhost ничего не слушает: ошибка сети означала бы, что дошли до SSH)
	o := ConvertOpts{Dir: "../testdata/flowseal", Bat: "general (ALT11).bat", Iface: "eth3", IpID: "asis"}
	if _, err := NewApp().DeploySSH(o, Router{Host: "127.0.0.1", Port: 1, User: "root"}, false, ""); err == nil || !strings.Contains(err.Error(), "неизвестный режим ip_id") {
		t.Errorf("DeploySSH(ip_id=asis): ожидалась ошибка режима до SSH, получено %v", err)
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
