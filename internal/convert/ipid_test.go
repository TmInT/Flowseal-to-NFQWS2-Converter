package convert

import (
	"path/filepath"
	"strings"
	"testing"

	lua "github.com/yuin/gopher-lua"

	"f2n/internal/flowseal"
)

func TestRewriteIpID(t *testing.T) {
	for _, c := range []struct {
		val, mode, want string
		changed         bool
	}{
		// zero в середине, в конце и перед repeats
		{"fake:blob=zero4:ip_id=zero:repeats=7", "rnd", "fake:blob=zero4:ip_id=rnd:repeats=7", true},
		{"multidisorder:pos=1,midsld-1:ip_id=zero", "seq:ip_id_conn", "multidisorder:pos=1,midsld-1:ip_id=seq:ip_id_conn", true},
		{"multisplit:pos=1:ip_id=zero", "none", "multisplit:pos=1:ip_id=none", true},
		{"fake:blob=x:ip_id=zero", "seq", "fake:blob=x:ip_id=seq", true},
		// ip_id_conn относился к заменяемой политике
		{"fake:blob=x:ip_id=zero:ip_id_conn:repeats=5", "rnd", "fake:blob=x:ip_id=rnd:repeats=5", true},
		{"fake:blob=x:ip_id=zero:ip_id_conn:repeats=5", "seq:ip_id_conn", "fake:blob=x:ip_id=seq:ip_id_conn:repeats=5", true},
		// «\:» - двоеточие внутри значения, а не разделитель
		{`fake:blob=x:sni=a\:b:ip_id=zero`, "rnd", `fake:blob=x:sni=a\:b:ip_id=rnd`, true},
		// без zero, с другой политикой и с похожим по написанию параметром - не трогается
		{"fake:blob=tls_google:tcp_ts=-600000:repeats=8", "rnd", "fake:blob=tls_google:tcp_ts=-600000:repeats=8", false},
		{"fake:blob=x:ip_id=rnd", "seq:ip_id_conn", "fake:blob=x:ip_id=rnd", false},
		{"fake:blob=x:ip_id=seq:ip_id_conn", "none", "fake:blob=x:ip_id=seq:ip_id_conn", false},
		{"fake:blob=x:xip_id=zero", "rnd", "fake:blob=x:xip_id=zero", false},
		{"fake:blob=x:ip_id", "rnd", "fake:blob=x:ip_id", false},
	} {
		got, changed := rewriteIpID(c.val, c.mode)
		if got != c.want || changed != c.changed {
			t.Errorf("rewriteIpID(%q, %q) = %q, %v; want %q, %v", c.val, c.mode, got, changed, c.want, c.changed)
		}
	}
}

func TestCheckIpID(t *testing.T) {
	for _, m := range append([]string{""}, IpIDModes()...) {
		if err := CheckIpID(m); err != nil {
			t.Errorf("режим %q отвергнут: %v", m, err)
		}
	}
	for _, m := range []string{"asis", "rnd:ip_id_conn", "RND", " rnd", "random", "seqgroup"} {
		if err := CheckIpID(m); err == nil {
			t.Errorf("режим %q принят", m)
		}
	}
}

// replaceModes - режимы, которыми заменяется zero: все значения выбора, кроме
// «как в стратегии». В списке умолчание идёт первым, «как в стратегии» - последним.
func replaceModes() []string {
	var out []string
	modes := IpIDModes()
	if modes[0] != DefaultIpID || modes[len(modes)-1] != AsIsIpID {
		panic("порядок выбора ip_id: умолчание должно идти первым, «как в стратегии» - последним")
	}
	for _, m := range modes {
		if m != AsIsIpID {
			out = append(out, m)
		}
	}
	return out
}

// Каждый режим для каждой линии: конфиг отличается от «как в стратегии» только
// подстановкой ip_id=<режим> вместо ip_id=zero.
func TestIpIDModeIsPureSubstitution(t *testing.T) {
	for _, mode := range replaceModes() {
		v1 := runPresetMode(t, fixtureDir, "general (ALT11)", "disabled", AsIsIpID)
		v1m := runPresetMode(t, fixtureDir, "general (ALT11)", "disabled", mode)
		if want := strings.ReplaceAll(v1.Conf, "ip_id=zero", "ip_id="+mode); v1m.Conf != want {
			t.Errorf("1.x ALT11, %s: конфиг отличается не только заменой ip_id=zero", mode)
		}
		if n := strings.Count(v1.Conf, "ip_id=zero"); n == 0 || strings.Count(v1m.Conf, "ip_id="+mode) != n {
			t.Errorf("1.x ALT11, %s: в стратегии %d инстансов с zero, в конфиге %d с режимом", mode, n, strings.Count(v1m.Conf, "ip_id="+mode))
		}
		v2 := runPreset2Mode(t, "general (ALT11)", "disabled", AsIsIpID)
		v2m := runPreset2Mode(t, "general (ALT11)", "disabled", mode)
		if want := strings.ReplaceAll(v2.Conf, "ip_id=zero", "ip_id="+mode); v2m.Conf != want {
			t.Errorf("2.0 ALT11, %s: конфиг отличается не только заменой ip_id=zero", mode)
		}
		for _, res := range []*Result{v1m, v2m} {
			if strings.Contains(res.Conf, "ip_id=zero") {
				t.Errorf("%s: в конфиге остался ip_id=zero", mode)
			}
			if len(res.Warnings) > 0 {
				t.Errorf("%s: предупреждения: %v", mode, res.Warnings)
			}
			want := "ip_id=zero заменён на ip_id=" + mode + " (инстансов: "
			if len(res.Infos) == 0 || !hasPrefixIn(res.Infos, want) {
				t.Errorf("%s: нет заметки о замене в %v", mode, res.Infos)
			}
		}
		// 2.0: в батнике 3 инстанса профиля Youtube, четвёртый - профиль YouTube WS из service.bat
		if want := "--lua-desync=multidisorder:pos=1,midsld-1:ip_id=" + mode; !strings.Contains(v2m.Conf, want) {
			t.Errorf("2.0 ALT11, %s: профиль YouTube WS не заменён (нет %q)", mode, want)
		}
		if !hasPrefixIn(v2m.Infos, "ip_id=zero заменён на ip_id="+mode+" (инстансов: 4)") {
			t.Errorf("2.0 ALT11, %s: ожидалось 4 заменённых инстанса: %v", mode, v2m.Infos)
		}
	}
}

func hasPrefixIn(list []string, prefix string) bool {
	for _, s := range list {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

// Все пресеты обеих линий, все режимы: замена везде, где была zero, и больше
// нигде; инстансов с режимом ровно столько, сколько было с zero. «Как в стратегии»
// оставляет zero на месте и ничего не замечает. Выход без выбранного режима (то,
// что получает пользователь по умолчанию) совпадает с явным DefaultIpID.
func TestIpIDModeAllPresets(t *testing.T) {
	for _, gf := range []string{"disabled", "all"} {
		for _, name := range presetNames(t) {
			base := runPresetMode(t, fixtureDir, name, gf, AsIsIpID)
			if hasPrefixIn(base.Infos, "ip_id") {
				t.Errorf("1.x %s (gf=%s), %s: заметка о замене, хотя ничего не заменялось: %v", name, gf, AsIsIpID, base.Infos)
			}
			if def := runPreset(t, name, gf); def.Conf != runPresetMode(t, fixtureDir, name, gf, DefaultIpID).Conf {
				t.Errorf("1.x %s (gf=%s): выход по умолчанию отличается от режима %s", name, gf, DefaultIpID)
			}
			for _, mode := range replaceModes() {
				res := runPresetMode(t, fixtureDir, name, gf, mode)
				if want := strings.ReplaceAll(base.Conf, "ip_id=zero", "ip_id="+mode); res.Conf != want {
					t.Errorf("1.x %s (gf=%s), %s: конфиг отличается не только заменой ip_id=zero", name, gf, mode)
				}
			}
		}
		for _, name := range presetNames2(t) {
			base := runPreset2Mode(t, name, gf, AsIsIpID)
			if hasPrefixIn(base.Infos, "ip_id") {
				t.Errorf("2.0 %s (gf=%s), %s: заметка о замене, хотя ничего не заменялось: %v", name, gf, AsIsIpID, base.Infos)
			}
			if def := runPreset2(t, name, gf); def.Conf != runPreset2Mode(t, name, gf, DefaultIpID).Conf {
				t.Errorf("2.0 %s (gf=%s): выход по умолчанию отличается от режима %s", name, gf, DefaultIpID)
			}
			for _, mode := range replaceModes() {
				res := runPreset2Mode(t, name, gf, mode)
				if want := strings.ReplaceAll(base.Conf, "ip_id=zero", "ip_id="+mode); res.Conf != want {
					t.Errorf("2.0 %s (gf=%s), %s: конфиг отличается не только заменой ip_id=zero", name, gf, mode)
				}
			}
		}
	}
}

// В стратегии без ip_id=zero (ALT13 1.10.4) выбранный режим ничего не меняет -
// и говорит об этом заметкой, а не молчит.
func TestIpIDModeNothingToReplace(t *testing.T) {
	base := runPreset(t, "general (ALT13)", "disabled")
	if strings.Contains(base.Conf, "ip_id=") {
		t.Fatalf("в пресете ALT13 не ожидался ip_id")
	}
	res := runPresetMode(t, fixtureDir, "general (ALT13)", "disabled", "rnd")
	if res.Conf != base.Conf {
		t.Errorf("ALT13: конфиг изменился, хотя в стратегии нет ip_id=zero")
	}
	if !hasPrefixIn(res.Infos, "ip_id: выбран режим rnd, но в стратегии нет ip_id=zero") {
		t.Errorf("ALT13: нет заметки «заменять нечего»: %v", res.Infos)
	}
}

// Значение --ip-id, которого в nfqws2 нет (seqgroup): без выбранного режима -
// прежнее предупреждение, с режимом - заменяется им с заметкой.
func TestIpIDModeReplacesUnsupported(t *testing.T) {
	b := newBlobStore("")
	p := &flowseal.Profile{FilterTCP: []string{"443"}, Desync: []string{"fake"}, IpID: "seqgroup"}
	m := mapProfile(p, b, "")
	if len(m.warns) != 1 || !strings.Contains(m.warns[0], "seqgroup") || len(m.infos) != 0 {
		t.Errorf("без режима: warns=%v infos=%v", m.warns, m.infos)
	}
	m = mapProfile(p, b, "seq:ip_id_conn")
	if len(m.warns) != 0 || len(m.infos) != 1 || !strings.Contains(m.infos[0], "ip_id=seq:ip_id_conn") {
		t.Errorf("с режимом: warns=%v infos=%v", m.warns, m.infos)
	}
	// по одному фейку на протокол: tls_client_hello и http_req
	if m.ipidN != 2 || strings.Count(strings.Join(m.args, "\n"), ":ip_id=seq:ip_id_conn") != 2 {
		t.Errorf("с режимом: ipidN=%d args=%v", m.ipidN, m.args)
	}
	// значения стратегии, не зависящие от ОС, режим не заменяет
	for ipID, want := range map[string]string{"": "", "seq": "", "rnd": "ip_id=rnd", "zero": "ip_id=none"} {
		m := mapProfile(&flowseal.Profile{FilterTCP: []string{"443"}, Desync: []string{"fake"}, IpID: ipID}, b, "none")
		got := strings.Join(m.args, "\n")
		if (want == "" && strings.Contains(got, "ip_id=")) || (want != "" && !strings.Contains(got, ":"+want)) || (m.ipidN > 0) != (ipID == "zero") {
			t.Errorf("--ip-id=%q с режимом none: args=%q ipidN=%d", ipID, got, m.ipidN)
		}
	}
}

// REPORT: режим указан в шапке всегда - выбранный или умолчание.
func TestIpIDReport(t *testing.T) {
	for mode, want := range map[string]string{
		"":               "rnd (случайный)",
		DefaultIpID:      "rnd (случайный)",
		AsIsIpID:         "как в стратегии (zero)",
		"seq:ip_id_conn": "seq:ip_id_conn (по порядку, с памятью по соединению)",
	} {
		if rep := buildReport(Options{BatFile: "x.bat", IpID: mode}, &Result{}); !strings.Contains(rep, " · ip_id: "+want) {
			t.Errorf("IpID=%q: в шапке REPORT нет «ip_id: %s»", mode, want)
		}
	}
}

// Неизвестный режим - ошибка до любых изменений, одинаково для CLI и GUI.
func TestIpIDInvalid(t *testing.T) {
	for _, dir := range []string{fixtureDir, fixtureDir2} {
		_, err := Run(Options{FlowsealDir: dir, BatFile: filepath.Join(dir, "general (ALT11).bat"), IpID: "asis"})
		if err == nil || !strings.Contains(err.Error(), "неизвестный режим ip_id") {
			t.Errorf("%s: ожидалась ошибка режима, получено %v", dir, err)
		}
	}
}

// runPresetMode / runPreset2Mode — пресет с выбранным режимом ip_id.
func runPresetMode(t *testing.T, dir, name, gf, mode string) *Result {
	t.Helper()
	res, err := Run(Options{
		FlowsealDir: dir, BatFile: filepath.Join(dir, name+".bat"),
		Interface: "eth3", Policy: "nfqws", GameFilter: gf, IpID: mode,
	})
	if err != nil {
		t.Fatalf("%s (%s): %v", name, mode, err)
	}
	return res
}

func runPreset2Mode(t *testing.T, name, gf, mode string) *Result {
	t.Helper()
	res, err := Run(Options{
		FlowsealDir: fixtureDir2, BatFile: filepath.Join(fixtureDir2, name+".bat"),
		Interface: "eth3", Policy: "nfqws", GameFilter: gf, SourceVer: "2",
		YoutubeWS: "ws-disorder", IpID: mode,
	})
	if err != nil {
		t.Fatalf("%s (%s): %v", name, mode, err)
	}
	return res
}

// Режимы читаются штатной apply_ip_id (zapret-lib.lua) ровно так, как их
// собирает rewriteIpID: аргументы --lua-desync превращаются в таблицу desync.arg
// так же, как это делает parse_lua_call в nfq2/nfqws.c (k=v - строка, отдельное
// слово - пустая строка, в Lua она истинна).
func TestLuaIpIDPolicy(t *testing.T) {
	v := newLuaVM(t)
	L := v.L
	// C-функции сложения по модулю: в VM инстансы гоняются без IP-заголовка,
	// и стандартных заглушек для них нет
	L.SetGlobal("u16add", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LNumber((L.CheckInt(1) + L.CheckInt(2)) & 0xFFFF))
		return 1
	}))
	apply := L.GetGlobal("apply_ip_id")
	if _, ok := apply.(*lua.LFunction); !ok {
		t.Fatal("apply_ip_id не определена")
	}
	// один вызов apply_ip_id(desync) для пакета с данным ip_id; track - тот же
	// объект между вызовами или новый (другое соединение)
	call := func(instance string, origID int, track *lua.LTable) (int, *lua.LTable) {
		dis := L.NewTable()
		ip := L.NewTable()
		ip.RawSetString("ip_id", lua.LNumber(origID))
		dis.RawSetString("ip", ip)
		d := L.NewTable()
		d.RawSetString("dis", dis)
		_, argstr, _ := strings.Cut(instance, ":")
		arg := L.NewTable()
		for _, kv := range splitLuaArgs(argstr) {
			k, val, _ := strings.Cut(kv, "=")
			arg.RawSetString(k, lua.LString(val))
		}
		d.RawSetString("arg", arg)
		if track != nil {
			d.RawSetString("track", track)
		}
		if err := L.CallByParam(lua.P{Fn: apply, NRet: 0, Protect: true}, d); err != nil {
			t.Fatalf("%s: %v", instance, err)
		}
		return int(lua.LVAsNumber(ip.RawGetString("ip_id"))), track
	}
	rnd := "fake:blob=zero4:ip_id=rnd:repeats=7"
	for i := 0; i < 50; i++ {
		if id, _ := call(rnd, 1000, nil); id < 1 || id > 0xFFFF {
			t.Fatalf("rnd: ip_id=%d, want 1..65535", id)
		}
	}
	if id, _ := call("fake:blob=zero4:ip_id=none:repeats=7", 1000, nil); id != 1000 {
		t.Errorf("none: ip_id=%d, want 1000 (как в оригинале)", id)
	}
	if id, _ := call("fake:blob=zero4:ip_id=zero:repeats=7", 1000, nil); id != 0 {
		t.Errorf("zero: ip_id=%d, want 0", id)
	}

	seqConn := "multidisorder:pos=1,midsld-1:ip_id=seq:ip_id_conn"
	// с памятью по соединению: нумерация идёт от номера пакета соединения,
	// в другом соединении начинается заново
	trackA := L.NewTable()
	trackA.RawSetString("lua_state", L.NewTable())
	id, _ := call(seqConn, 100, trackA)
	id, _ = call(seqConn, 5000, trackA)
	if id != 101 {
		t.Errorf("seq:ip_id_conn, второй пакет соединения A: ip_id=%d, want 101", id)
	}
	trackB := L.NewTable()
	trackB.RawSetString("lua_state", L.NewTable())
	if id, _ := call(seqConn, 7000, trackB); id != 7000 {
		t.Errorf("seq:ip_id_conn, соединение B: ip_id=%d, want 7000 (своя нумерация)", id)
	}
	if got := int(lua.LVAsNumber(trackA.RawGetString("lua_state").(*lua.LTable).RawGetString("ip_id"))); got != 102 {
		t.Errorf("seq:ip_id_conn: в track A сохранено %d, want 102", got)
	}
	// без ip_id_conn (режим nfqws2 по умолчанию) нумерация общая для инстанса:
	// первый пакет идёт со своим номером, следующие - за последним
	// сгенерированным, даже если у них самих номер другой
	seq := L.GetGlobal("apply_ip_id")
	d := L.NewTable()
	d.RawSetString("arg", L.NewTable())
	for _, c := range []struct{ orig, want int }{{9000, 9000}, {5000, 9001}, {100, 9002}} {
		dis := L.NewTable()
		ip := L.NewTable()
		ip.RawSetString("ip_id", lua.LNumber(c.orig))
		dis.RawSetString("ip", ip)
		d.RawSetString("dis", dis)
		if err := L.CallByParam(lua.P{Fn: seq, NRet: 0, Protect: true}, d); err != nil {
			t.Fatal(err)
		}
		if got := int(lua.LVAsNumber(ip.RawGetString("ip_id"))); got != c.want {
			t.Errorf("seq без ip_id_conn, пакет с номером %d: ip_id=%d, want %d", c.orig, got, c.want)
		}
	}
}
