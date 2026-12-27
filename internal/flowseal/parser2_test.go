package flowseal

import (
	"reflect"
	"strings"
	"testing"
)

func TestDetectVersion(t *testing.T) {
	v, err := DetectVersion(`../../testdata/flowseal2/general (ALT11).bat`)
	if err != nil || v != 2 {
		t.Fatalf("v=%d err=%v, want 2", v, err)
	}
	v, err = DetectVersion(`../../testdata/flowseal/general (ALT11).bat`)
	if err != nil || v != 1 {
		t.Fatalf("v=%d err=%v, want 1", v, err)
	}
}

// Структура ALT11 из Flowseal 2.0: 9 профилей + шаблоны i/h (резолвятся).
func TestParseBatV2Structure(t *testing.T) {
	p, err := ParseBatV2(`../../testdata/flowseal2/general (ALT11).bat`, "1024-65535", "1024-65535", "ws-disorder")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("profiles=%d wfTCP=%v wfUDP=%v globals=%v inline=%v lua=%v warns=%v",
		len(p.Profiles), p.WfTCP, p.WfUDP, p.Globals, p.Inline, p.LuaFiles, p.Warns)
	for _, pr := range p.Profiles {
		t.Logf("#%d name=%q tcp=%v udp=%v l7=%v chain=%d hosts=%v ipset=%v excl=%v game=%v",
			pr.Index, pr.Name, pr.FilterTCP, pr.FilterUDP, pr.FilterL7, len(pr.Chain),
			pr.HostlistFiles, pr.IpsetFiles, pr.IpsetExcludeFiles, pr.GamePorts)
	}
	if len(p.Profiles) != 10 {
		t.Fatalf("profiles=%d, want 10 (9 своих + GooglevideoWS)", len(p.Profiles))
	}
	if len(p.WfTCP) == 0 || len(p.WfUDP) == 0 {
		t.Fatalf("wf ports lost: %v %v", p.WfTCP, p.WfUDP)
	}
	if !p.GameUsed {
		t.Fatalf("GameUsed not detected")
	}
	if len(p.Inline) == 0 || p.Inline[0] != "--blob=zero4:0x00000000" {
		t.Fatalf("inline blob: %v", p.Inline)
	}
	if len(p.Globals) == 0 || p.Globals[0] != "--ipcache-hostname=1" {
		t.Fatalf("globals: %v", p.Globals)
	}
	// шаблоны i/h не должны попасть в профили
	for _, pr := range p.Profiles {
		if pr.Name == "" {
			t.Errorf("профиль #%d без имени", pr.Index)
		}
	}
	// шаблон h принёс exclude-списки в Domain Quic
	found := false
	for _, pr := range p.Profiles {
		if pr.Name == "Domain Quic" {
			found = true
			if len(pr.IpsetExcludeFiles) == 0 || len(pr.HostlistExclude) == 0 {
				t.Errorf("Domain Quic: импорт шаблонов потерян: excl=%v hExcl=%v", pr.IpsetExcludeFiles, pr.HostlistExclude)
			}
			if len(pr.Chain) != 4 { // payload + fake + fake + udplen
				t.Errorf("Domain Quic: chain=%d: %v", len(pr.Chain), pr.Chain)
			}
		}
	}
	if !found {
		t.Fatalf("профиль Domain Quic не найден")
	}
	// GooglevideoWS: wssize-профиль YouTube WS на месте Domain Quic (позиция %YoutubeWSProfile%)
	if p.Profiles[0].Name != "GooglevideoWS" {
		t.Errorf("первый профиль = %q, want GooglevideoWS", p.Profiles[0].Name)
	}
	if len(p.LuaFiles) != 2 || p.LuaFiles[0] != "wssize-compensate.lua" || p.LuaFiles[1] != "wssize-retry.lua" {
		t.Errorf("LuaFiles=%v, want wssize-compensate.lua + wssize-retry.lua", p.LuaFiles)
	}
}

// Выключенный YouTube WS: ни глобальных опций, ни профиля.
func TestParseBatV2YTWSDisabled(t *testing.T) {
	p, err := ParseBatV2(`../../testdata/flowseal2/general (ALT11).bat`, "", "", "disabled")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Globals) != 0 {
		t.Errorf("globals=%v, want пусто", p.Globals)
	}
	for _, pr := range p.Profiles {
		if pr.Name == "GooglevideoWS" {
			t.Errorf("GooglevideoWS не должен существовать при disabled")
		}
	}
	if len(p.Profiles) != 9 {
		t.Errorf("profiles=%d, want 9 (без GooglevideoWS)", len(p.Profiles))
	}
	// gf=disabled: порты %GameFilter% развернулись в пустоту, профили помечены game
	for _, pr := range p.Profiles {
		if pr.Name == "GameFilter TCP" && !pr.GamePorts {
			t.Errorf("GameFilter TCP без пометки game")
		}
	}
}

// Определения из настоящего service.bat релиза 2.0.0 дают тот же разбор, что встроенная копия.
func TestParseBatV2DefsFromRelease(t *testing.T) {
	bat := `../../testdata/flowseal2/general (ALT11).bat`
	defs := ReadService(`../../testdata/flowseal-service/2.0.0`).WS
	a, err := ParseBatV2Defs(bat, "", "", "ws-fake", false, defs)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseBatV2Defs(bat, "", "", "ws-fake", true, defs)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseBatV2(bat, "", "", "ws-fake")
	if err != nil {
		t.Fatal(err)
	}
	// release: масштаб подменён, остальное — как при встроенной копии
	if want := "--lua-desync=wssize:wsize=1:scale=6"; !containsStr(a.Profiles[0].Chain, want) {
		t.Errorf("release, default: в GooglevideoWS нет %q: %v", want, a.Profiles[0].Chain)
	}
	if want := "--lua-desync=wssize:wsize=1:scale=1"; !containsStr(b.Profiles[0].Chain, want) {
		t.Errorf("release, exact: в GooglevideoWS нет %q: %v", want, b.Profiles[0].Chain)
	}
	// встроенная копия дословна: без service.bat выход совпадает с ним (при том же масштабе)
	d, err := ParseBatV2Defs(bat, "", "", "ws-fake", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(b, d) {
		t.Errorf("разбор с service.bat релиза отличается от встроенного: %v != %v", b, d)
	}
	// ws-fake: блоб gz приходит глобальным аргументом режима
	if len(c.Inline) == 0 || c.Inline[0] != "--blob=gz:0x00000000" {
		t.Errorf("ws-fake: Inline=%v, want первым --blob=gz:0x00000000", c.Inline)
	}
	// прочие режимы блоб gz не объявляют — как в service.bat
	e, err := ParseBatV2Defs(bat, "", "", "ws-disorder", false, defs)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range e.Inline {
		if strings.HasPrefix(in, "--blob=gz:") {
			t.Errorf("ws-disorder: лишний блоб gz: %v", e.Inline)
		}
	}
}

// Ветка Flowseal с wssize_fixer: в профиле нет in-range и wssize_compensate, lua-файл
// один, масштаб окна подменяется в wssize_fixer.
func TestParseBatV2DefsFixer(t *testing.T) {
	bat := `../../testdata/flowseal2/general (ALT11).bat`
	defs := ReadService(`../../testdata/flowseal-service/main-20261225`).WS
	if defs == nil {
		t.Fatal("service.bat ветки не разобран")
	}
	for _, c := range []struct {
		exact bool
		scale string
	}{
		{false, "6"},
		{true, "1"},
	} {
		p, err := ParseBatV2Defs(bat, "", "", "ws-disorder", c.exact, defs)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Warns) > 0 {
			t.Errorf("exact=%v: предупреждения: %v", c.exact, p.Warns)
		}
		want := []string{"--payload=all", "--lua-desync=wssize_first_retry",
			"--lua-desync=wssize_fixer:wsize=1:scale=" + c.scale, "--payload=tls_client_hello",
			"--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero"}
		if p.Profiles[0].Name != "GooglevideoWS" || !reflect.DeepEqual(p.Profiles[0].Chain, want) {
			t.Errorf("exact=%v: GooglevideoWS=%v, want %v", c.exact, p.Profiles[0].Chain, want)
		}
		if !reflect.DeepEqual(p.LuaFiles, []string{"wssize-retry.lua"}) {
			t.Errorf("exact=%v: LuaFiles=%v, want [wssize-retry.lua]", c.exact, p.LuaFiles)
		}
		if len(p.Globals) == 0 || p.Globals[0] != "--ipcache-hostname=1" {
			t.Errorf("exact=%v: globals=%v", c.exact, p.Globals)
		}
	}
	// режима нет в service.bat — ошибка перечисляет режимы оттуда
	_, err := ParseBatV2Defs(bat, "", "", "ws-magic", false, defs)
	if err == nil || !strings.Contains(err.Error(), "ws-magic") || !strings.Contains(err.Error(), "disabled, ws-fake, ws-disorder, ws-disorder2") {
		t.Errorf("want ошибка со списком режимов, got %v", err)
	}
	// имя режима без учёта регистра, как /i в service.bat
	if _, err := ParseBatV2Defs(bat, "", "", "WS-Disorder", false, defs); err != nil {
		t.Errorf("WS-Disorder: %v", err)
	}
}

func TestWsScale(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"--lua-desync=wssize:wsize=1:scale=1", "--lua-desync=wssize:wsize=1:scale=6"},
		{"--lua-desync=wssize_fixer:wsize=1:scale=1", "--lua-desync=wssize_fixer:wsize=1:scale=6"},
		{"--payload=tls_client_hello --lua-desync=wssize:wsize=1:scale=1 --lua-desync=fake:blob=gz:tcp_seq=-10000",
			"--payload=tls_client_hello --lua-desync=wssize:wsize=1:scale=6 --lua-desync=fake:blob=gz:tcp_seq=-10000"},
		// не трогает: соседний wssize-экземпляр, параметр чужого экземпляра, экземпляр без scale=
		{"--lua-desync=wssize_compensate --lua-desync=wssize_first_retry", "--lua-desync=wssize_compensate --lua-desync=wssize_first_retry"},
		{"--lua-desync=fake:blob=wssize:scale=1", "--lua-desync=fake:blob=wssize:scale=1"},
		{"--lua-desync=wssize:wsize=1", "--lua-desync=wssize:wsize=1"},
	} {
		if got := wsScale(c.in, "6"); got != c.want {
			t.Errorf("wsScale(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
