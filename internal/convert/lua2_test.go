package convert

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	lua "github.com/yuin/gopher-lua"
)

// Прогоны конфигов Flowseal 2.0 на тех же библиотеках zapret2, что и v1
// (см. lua_test.go). Lua-файлы Flowseal (wssize-*, quic-upgrade) в конфиг
// встроены hex'ом — загрузчик конфига выполняет их как есть.

const fixtureDir2 = "../../testdata/flowseal2"

func presetNames2(t *testing.T) []string {
	t.Helper()
	ents, err := os.ReadDir(fixtureDir2)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".bat") {
			names = append(names, strings.TrimSuffix(e.Name(), ".bat"))
		}
	}
	return names
}

func runPreset2(t *testing.T, name, gf string) *Result {
	t.Helper()
	return runPreset2WS(t, name, gf, "", false)
}

// runPreset2WS — то же с явным режимом YouTube WS (по умолчанию он выключен).
func runPreset2WS(t *testing.T, name, gf, ytws string, exact bool) *Result {
	t.Helper()
	res, err := Run(Options{
		FlowsealDir: fixtureDir2, BatFile: filepath.Join(fixtureDir2, name+".bat"),
		Interface: "eth3", Policy: "nfqws", GameFilter: gf, SourceVer: "2",
		YoutubeWS: ytws, YoutubeWSExact: exact,
	})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return res
}

// Каждый инстанс каждого пресета 2.0 — функция, существующая в VM после загрузки
// конфига (штатные библиотеки + встроенные lua Flowseal).
func TestLuaV2EveryInstanceResolves(t *testing.T) {
	v := newLuaVM(t)
	for _, name := range presetNames2(t) {
		lines := v.loadConf(runPreset2(t, name, "all").Conf)
		if len(lines) == 0 {
			t.Errorf("%s: в конфиге нет ни одного инстанса", name)
			continue
		}
		for _, l := range lines {
			if _, ok := v.L.GetGlobal(v.fn(l)).(*lua.LFunction); !ok {
				t.Errorf("%s: неизвестная функция %s", name, v.fn(l))
			}
		}
	}
}

// Профиль GooglevideoWS (YouTube WS ws-disorder): multidisorder по 1,midsld-1 —
// позиция 1 C-резолвер отдаёт в Lua как 2 (разрез после первого байта), вместе
// с midsld-1 (107) получается 3 сегмента, вместе равные исходному пейлоаду.
func TestLuaV2WssizeProfileMultidisorder(t *testing.T) {
	v := newLuaVM(t)
	lines := v.loadConf(runPreset2WS(t, "general (ALT11)", "disabled", "ws-disorder", false).Conf)
	line := mustLine(t, lines, "multidisorder:pos=1,midsld-1:ip_id=zero")
	if verdict := v.run(line, "tls_client_hello"); verdict != 2 || len(v.sends) != 3 {
		t.Fatalf("verdict=%d sends=%d, want DROP и 3 сегмента", verdict, len(v.sends))
	}
	data := testPayload()
	// разрезы после байта 1 и перед байтом 107 (midsld-1): части data[:1],
	// data[1:106] и data[106:]; порядок disorder — обратный
	if len(v.sends) == 3 &&
		v.sends[0].payload == data[106:] && v.sends[1].payload == data[1:106] && v.sends[2].payload == data[:1] {
		return
	}
	t.Errorf("сегменты не равны data[:1], data[1:106] и data[106:]: %d, %d и %d байт",
		len(v.sends[0].payload), len(v.sends[1].payload), len(v.sends[2].payload))
}

// quic_upgrade из quic-upgrade.lua Flowseal: шлёт QUIC v2 long header с DCID/SCID
// и добивкой до 1200 байт.
func TestLuaV2QuicUpgrade(t *testing.T) {
	v := newLuaVM(t)
	lines := v.loadConf(runPreset2(t, "general (FAKE TLS AUTO ALT4)", "disabled").Conf)
	line := mustLine(t, lines, "quic_upgrade")
	// QUIC v1 initial: флаг, версия 00 00 00 01, DCID 8 байт, SCID 4 байта + хвост
	pl := "\xc0\x00\x00\x00\x01" + "\x0812345678" + "\x04abcd" + strings.Repeat("z", 100)
	L := v.L
	fn, argstr, _ := strings.Cut(line, ":")
	d := L.NewTable()
	dis := L.NewTable()
	dis.RawSetString("udp", L.NewTable())
	dis.RawSetString("payload", lua.LString(pl))
	d.RawSetString("dis", dis)
	d.RawSetString("outgoing", lua.LTrue)
	d.RawSetString("replay_piece", lua.LNumber(1))
	arg := L.NewTable()
	for _, kv := range strings.Split(argstr, ":") {
		if kv == "" {
			continue
		}
		k, val, _ := strings.Cut(kv, "=")
		arg.RawSetString(k, lua.LString(val))
	}
	d.RawSetString("arg", arg)
	f := L.GetGlobal(fn)
	if _, ok := f.(*lua.LFunction); !ok {
		t.Fatalf("функция %s не определена", fn)
	}
	if err := L.CallByParam(lua.P{Fn: f, NRet: 1, Protect: true}, lua.LNil, d); err != nil {
		t.Fatalf("%s: %v", line, err)
	}
	L.Pop(1)
	if len(v.sends) != 1 {
		t.Fatalf("sends=%d, want 1", len(v.sends))
	}
	s := v.sends[0]
	// заголовок v2 long header (d06b3343cf) + длина DCID, DCID, длина SCID, SCID
	wantHead := "\xd0\x6b\x33\x43\xcf" + "\x0812345678" + "\x04abcd"
	if len(s.payload) != 1200 || !strings.HasPrefix(s.payload, wantHead) {
		t.Errorf("payload: len=%d head=%q, want 1200 и v2-заголовок", len(s.payload), s.payload[:min(20, len(s.payload))])
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
