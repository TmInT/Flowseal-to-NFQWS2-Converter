package flowseal

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const svcFixtures = `../../testdata/flowseal-service`

// Встроенная копия определений YouTube WS — дословно из service.bat релиза Flowseal 2.0.0.
func TestBuiltinWSMatchesRelease(t *testing.T) {
	svc := ReadService(svcFixtures + `/2.0.0`)
	if svc == nil || svc.WS == nil {
		t.Fatal("service.bat релиза 2.0.0 не разобран")
	}
	if svc.Version != "2.0.0" {
		t.Errorf("Version=%q, want 2.0.0", svc.Version)
	}
	want := BuiltinWS()
	if svc.WS.Options != want.Options || svc.WS.Profile != want.Profile || !reflect.DeepEqual(svc.WS.Modes, want.Modes) {
		t.Errorf("встроенная копия разошлась с service.bat релиза 2.0.0:\n got  %+v\n want %+v", svc.WS, want)
	}
	if svc.WS.Keeper() != "wssize_compensate" {
		t.Errorf("Keeper=%q, want wssize_compensate", svc.WS.Keeper())
	}
}

// Ветка Flowseal после 18.12.2026: номер версии в service.bat тот же, режимы те же,
// но в профиле вместо своего lua-файла штатный wssize_fixer, и в YoutubeWSOptions
// остался один lua-файл.
func TestServiceMainBranchFixer(t *testing.T) {
	svc := ReadService(svcFixtures + `/main-20261225`)
	if svc == nil || svc.WS == nil {
		t.Fatal("service.bat ветки не разобран")
	}
	if svc.Version != "2.0.0" {
		t.Errorf("Version=%q, want 2.0.0 (в ветке номер ещё не поднят)", svc.Version)
	}
	ws := svc.WS
	if ws.Keeper() != "wssize_fixer" {
		t.Fatalf("Keeper=%q, want wssize_fixer", ws.Keeper())
	}
	if want := `--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@"..\lua\wssize-retry.lua"`; ws.Options != want {
		t.Errorf("Options=%q, want %q", ws.Options, want)
	}
	if want := `--lua-desync=wssize_first_retry --lua-desync=wssize_fixer:wsize=1:scale=1 --payload=tls_client_hello %YoutubeWSActions% --new`; !strings.HasSuffix(ws.Profile, want) {
		t.Errorf("Profile=%q, want суффикс %q", ws.Profile, want)
	}
	if strings.Contains(ws.Options+ws.Profile, "wssize_compensate") || strings.Contains(ws.Profile, "--in-range") {
		t.Errorf("в профиле ветки не должно быть wssize_compensate и in-range: %q", ws.Profile)
	}
	if !reflect.DeepEqual(ws.Modes, BuiltinWS().Modes) {
		t.Errorf("режимы изменились: %+v", ws.Modes)
	}
}

func TestServiceMissing(t *testing.T) {
	if ReadService("") != nil {
		t.Errorf("пустая папка: want nil")
	}
	if ReadService(t.TempDir()) != nil {
		t.Errorf("папка без service.bat: want nil")
	}
	// в фикстурах стратегий service.bat нет — конвертер берёт встроенный образец
	if ReadService(`../../testdata/flowseal2`) != nil {
		t.Errorf("в testdata/flowseal2 не должно быть service.bat")
	}
}

// service.bat есть, но блока YouTube WS в нём нет (линия 1.x) — версия читается, defs nil.
func TestServiceNoWSDefs(t *testing.T) {
	svc := parseService("@echo off\nset \"LOCAL_VERSION=1.10.4\"\nset \"YoutubeWSOptions=\"\nset \"YoutubeWSProfile=\"\n")
	if svc.Version != "1.10.4" || svc.WS != nil {
		t.Errorf("got %+v, want версия 1.10.4 без определений", svc)
	}
	// определения считаются найденными, только когда есть все три части
	for _, text := range []string{
		"call :youtube_ws_mode ws-disorder \"--lua-desync=multidisorder\"\nset \"YoutubeWSProfile=--name=GooglevideoWS\"\n",
		"set \"YoutubeWSOptions=--ipcache-hostname=1\"\nset \"YoutubeWSProfile=--name=GooglevideoWS\"\n",
		"call :youtube_ws_mode ws-disorder \"x\"\nset \"YoutubeWSOptions=--ipcache-hostname=1\"\n",
	} {
		if svc := parseService(text); svc.WS != nil {
			t.Errorf("неполные определения приняты: %+v", svc.WS)
		}
	}
	// обнуление в начале блока не считается определением
	svc = parseService("set \"YoutubeWSOptions=\"\nset \"YoutubeWSOptions=--ipcache-hostname=1\"\n" +
		"call :youtube_ws_mode disabled\nset \"YoutubeWSProfile=--name=GooglevideoWS\"\n")
	if svc.WS == nil || svc.WS.Options != "--ipcache-hostname=1" {
		t.Errorf("Options=%+v, want --ipcache-hostname=1", svc.WS)
	}
}

// Имя файла в другом регистре (чувствительная к регистру ФС).
func TestReadServiceCaseInsensitiveName(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "SERVICE.BAT"), []byte("@echo off\r\nset \"LOCAL_VERSION=2.0.0\"\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	svc := ReadService(dir)
	if svc == nil || svc.Version != "2.0.0" {
		t.Errorf("got %+v, want версия 2.0.0", svc)
	}
}

func TestSplitCmdArgs(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []string
	}{
		{"disabled", []string{"disabled"}},
		{"ws-disorder \"--lua-desync=multidisorder:pos=1\"", []string{"ws-disorder", "--lua-desync=multidisorder:pos=1"}},
		{"ws-fake \"--lua-desync=fake:blob=gz --lua-desync=multidisorder\" \"--blob=gz:0x00000000\"",
			[]string{"ws-fake", "--lua-desync=fake:blob=gz --lua-desync=multidisorder", "--blob=gz:0x00000000"}},
		{"--blob=gz:0x00000000", []string{"--blob=gz:0x00000000"}},
		{"  a   b  ", []string{"a", "b"}},
		{"", nil},
	} {
		if got := splitCmdArgs(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("splitCmdArgs(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestVerifiedVersions(t *testing.T) {
	if !Verified("2.0.0") {
		t.Errorf("2.0.0 должна быть проверенной")
	}
	for _, v := range []string{"2.0.1", "1.10.4", ""} {
		if Verified(v) {
			t.Errorf("%q не должна быть проверенной", v)
		}
	}
	if VerifiedList() != "2.0.0" {
		t.Errorf("VerifiedList()=%q: список изменился — обнови ожидание и README", VerifiedList())
	}
}
