package convert

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	lua "github.com/yuin/gopher-lua"
)

const (
	fixtureService  = `../../testdata/flowseal-service`
	fixWSRetryStart = "loadstring(parse_hex('6c6f63616c2062756467657473" // начало wssize-retry.lua
)

// copyTree — копия дерева файлов (для сборки макета папки Flowseal во временной папке).
func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(to, data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// releaseFlowsealDir — папка релиза Flowseal 2.0.0: фикстуры стратегий + настоящий service.bat.
func releaseFlowsealDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	copyTree(t, `../../testdata/flowseal2`, dir)
	svc, err := os.ReadFile(filepath.Join(fixtureService, "2.0.0", "service.bat"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "service.bat"), svc, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// devFlowsealDir — макет папки Flowseal ветки после 18.12.2026: стратегии и списки
// релиза 2.0.0 (не менялись), service.bat ветки и lua без wssize-compensate.lua.
func devFlowsealDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	copyTree(t, `../../testdata/flowseal2`, dir)
	svc, err := os.ReadFile(filepath.Join(fixtureService, "main-20261225", "service.bat"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "service.bat"), svc, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "lua", "wssize-compensate.lua")); err != nil {
		t.Fatal(err)
	}
	return dir
}

// Папка релиза 2.0.0 целиком, с service.bat: выход тот же, что у фикстур без service.bat
// (встроенная копия дословная), в журнале — версия и отметка, что она проверена.
func TestV2FlowsealReleaseFolder(t *testing.T) {
	dir := releaseFlowsealDir(t)
	opts := Options{
		FlowsealDir: dir,
		BatFile:     filepath.Join(dir, "general (ALT13).bat"),
		Interface:   "eth3", Policy: "nfq", GameFilter: "disabled", SourceVer: "2",
	}
	res, err := Run(opts)
	if err != nil {
		t.Fatal(err)
	}
	same, err := Run(Options{
		FlowsealDir: `../../testdata/flowseal2`,
		BatFile:     `../../testdata/flowseal2/general (ALT13).bat`,
		Interface:   "eth3", Policy: "nfq", GameFilter: "disabled", SourceVer: "2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Conf != same.Conf {
		t.Errorf("папка с service.bat 2.0.0 даёт другой конфиг, чем без него")
	}
	if res.WSScript != "wssize_compensate" || res.Flowseal != "2.0.0 (проверена)" {
		t.Errorf("WSScript=%q Flowseal=%q", res.WSScript, res.Flowseal)
	}
	if len(res.Warnings) > 0 {
		t.Errorf("предупреждения: %v", res.Warnings)
	}
	joined := strings.Join(res.Infos, "\n")
	for _, sub := range []string{"Flowseal 2.0.0: версия проверена с этим конвертером", "из service.bat Flowseal) с wssize wsize=1:scale=6"} {
		if !strings.Contains(joined, sub) {
			t.Errorf("в журнале нет %q: %q", sub, joined)
		}
	}
	report := buildReport(opts, res)
	if !strings.Contains(report, "Flowseal: 2.0.0 (проверена)") || !strings.Contains(report, "скрипт `wssize_compensate`") {
		t.Errorf("в REPORT нет версии Flowseal или скрипта компенсации")
	}
}

// Папка новой Flowseal (wssize_fixer): конвертация без предупреждений, в профиле
// wssize_fixer с масштабом окна как у роутера, удалённого lua-файла в конфиге нет.
func TestV2FlowsealFixerFolder(t *testing.T) {
	dir := devFlowsealDir(t)
	for _, c := range []struct {
		exact        bool
		want, unwant string
	}{{false, "--lua-desync=wssize_fixer:wsize=1:scale=6", "--lua-desync=wssize_fixer:wsize=1:scale=1"},
		{true, "--lua-desync=wssize_fixer:wsize=1:scale=1", "--lua-desync=wssize_fixer:wsize=1:scale=6"}} {
		opts := Options{
			FlowsealDir: dir,
			BatFile:     filepath.Join(dir, "general (ALT11).bat"),
			Interface:   "eth3", Policy: "nfq", GameFilter: "disabled", SourceVer: "2",
			YoutubeWS: "ws-disorder", YoutubeWSExact: c.exact,
		}
		res, err := Run(opts)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Warnings) > 0 {
			t.Fatalf("exact=%v: предупреждения: %v", c.exact, res.Warnings)
		}
		custom := section(res.Conf, "NFQWS_ARGS_CUSTOM")
		if !strings.Contains(custom, c.want) || strings.Contains(custom, c.unwant) {
			t.Errorf("exact=%v: в CUSTOM нет %q (или есть %q): %q", c.exact, c.want, c.unwant, custom)
		}
		for _, sub := range []string{"--hostlist-domains=googlevideo.com", "--payload=all", "--lua-desync=wssize_first_retry",
			"--payload=tls_client_hello", "--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero"} {
			if !strings.Contains(custom, sub) {
				t.Errorf("exact=%v: в CUSTOM нет %q", c.exact, sub)
			}
		}
		for _, unwanted := range []string{"wssize_compensate", "--in-range=-s1", "--lua-desync=wssize:"} {
			if strings.Contains(custom, unwanted) {
				t.Errorf("exact=%v: в CUSTOM есть %q", c.exact, unwanted)
			}
		}
		if !strings.Contains(section(res.Conf, "NFQWS_BASE_ARGS"), "--ipcache-hostname=1") {
			t.Errorf("exact=%v: нет --ipcache-hostname", c.exact)
		}
		// lua Flowseal: только wssize-retry.lua, он встроен
		if !strings.Contains(res.Conf, fixWSRetryStart) {
			t.Errorf("exact=%v: wssize-retry.lua не встроен", c.exact)
		}
		if res.WSScript != "wssize_fixer" || res.Flowseal != "2.0.0 (проверена)" {
			t.Errorf("exact=%v: WSScript=%q Flowseal=%q", c.exact, res.WSScript, res.Flowseal)
		}
		joined := strings.Join(res.Infos, "\n")
		if !strings.Contains(joined, "из service.bat Flowseal) с wssize_fixer wsize=1:scale=6") && !c.exact {
			t.Errorf("в журнале нет профиля wssize_fixer: %q", joined)
		}
		if c.exact && !strings.Contains(joined, "полного перехвата исходящих пакетов клиента") {
			t.Errorf("в журнале нет требования точного режима для wssize_fixer: %q", joined)
		}
		if !strings.Contains(joined, "wssize_fixer появился в zapret2 v1.0.9 - на роутере нужен пакет nfqws2-keenetic 1.5.4 или новее") {
			t.Errorf("в журнале нет требования к пакету для wssize_fixer: %q", joined)
		}
		// пояснения в REPORT — про wssize_fixer, а не про скрипт 2.0.0
		report := buildReport(opts, res)
		for _, sub := range []string{"Flowseal: 2.0.0 (проверена)", "wssize_fixer", "исходящем пакете клиента"} {
			if !strings.Contains(report, sub) {
				t.Errorf("exact=%v: в REPORT нет %q", c.exact, sub)
			}
		}
		if strings.Contains(report, "wssize_compensate") {
			t.Errorf("exact=%v: в REPORT упомянут wssize_compensate", c.exact)
		}
		// экземпляры профиля резолвятся в Lua (wssize_fixer — штатная функция zapret2)
		v := newLuaVM(t)
		for _, l := range v.loadConf(res.Conf) {
			if _, ok := v.L.GetGlobal(v.fn(l)).(*lua.LFunction); !ok {
				t.Errorf("exact=%v: неизвестная функция %s", c.exact, v.fn(l))
			}
		}
	}
}

// Все 24 пресета на папке новой Flowseal — без предупреждений (в том числе нет жалобы
// на отсутствующий wssize-compensate.lua), профили с wssize_fixer.
func TestV2AllPresetsFixerFolder(t *testing.T) {
	dir := devFlowsealDir(t)
	names := []string{
		"general", "general (ALT)", "general (ALT2)", "general (ALT3)", "general (ALT4)",
		"general (ALT5)", "general (ALT6)", "general (ALT7)", "general (ALT8)", "general (ALT9)",
		"general (ALT10)", "general (ALT11)", "general (ALT12)", "general (ALT13)", "general (ALT14)",
		"general (EXP)",
		"general (FAKE TLS AUTO)", "general (FAKE TLS AUTO ALT)", "general (FAKE TLS AUTO ALT2)",
		"general (FAKE TLS AUTO ALT3)", "general (FAKE TLS AUTO ALT4)",
		"general (SIMPLE FAKE)", "general (SIMPLE FAKE ALT)", "general (SIMPLE FAKE ALT2)",
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			res, err := Run(Options{
				FlowsealDir: dir,
				BatFile:     filepath.Join(dir, name+".bat"),
				Interface:   "eth3", Policy: "nfq", GameFilter: "disabled", SourceVer: "2",
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Warnings) > 0 {
				t.Fatalf("предупреждения: %v", res.Warnings)
			}
			if !strings.Contains(res.Conf, "--lua-desync=wssize_fixer:wsize=1:scale=6") || strings.Contains(res.Conf, "wssize_compensate") {
				t.Fatalf("профиль GooglevideoWS не из service.bat папки")
			}
		})
	}
}

// Режимы ws-fake и ws-disorder2 на папке новой Flowseal: действия и блоб gz — из service.bat.
func TestV2FixerFolderModes(t *testing.T) {
	dir := devFlowsealDir(t)
	res, err := Run(Options{
		FlowsealDir: dir,
		BatFile:     filepath.Join(dir, "general.bat"),
		Interface:   "eth3", Policy: "nfq", GameFilter: "disabled", SourceVer: "2",
		YoutubeWS: "ws-fake",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"--lua-desync=wssize_fixer:wsize=1:scale=6", "--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5", "--blob=gz:0x00000000"} {
		if !strings.Contains(res.Conf, sub) {
			t.Errorf("ws-fake: в конфиге нет %q", sub)
		}
	}
	// при выключенном WS профиль берётся не из service.bat — заметок о нём быть не должно
	off, err := Run(Options{
		FlowsealDir: dir,
		BatFile:     filepath.Join(dir, "general.bat"),
		Interface:   "eth3", Policy: "nfq", GameFilter: "disabled", SourceVer: "2",
		YoutubeWS: "disabled",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(off.Infos, "\n"), "service.bat Flowseal) с") || off.WSScript != "" {
		t.Errorf("при выключенном WS есть заметка о профиле: %q", strings.Join(off.Infos, "\n"))
	}
}

// Версия Flowseal, с которой конвертер не сверялся: конвертация идёт, но с предупреждением
// (строгий режим на нём останавливается) и пометкой в REPORT.
func TestV2FlowsealUnverifiedVersion(t *testing.T) {
	dir := devFlowsealDir(t)
	svcPath := filepath.Join(dir, "service.bat")
	svc, err := os.ReadFile(svcPath)
	if err != nil {
		t.Fatal(err)
	}
	replaced := strings.Replace(string(svc), `set "LOCAL_VERSION=2.0.0"`, `set "LOCAL_VERSION=9.9.9"`, 1)
	if replaced == string(svc) {
		t.Fatal("строка версии в макете не найдена")
	}
	if err := os.WriteFile(svcPath, []byte(replaced), 0o644); err != nil {
		t.Fatal(err)
	}
	opts := Options{
		FlowsealDir: dir,
		BatFile:     filepath.Join(dir, "general (ALT13).bat"),
		Interface:   "eth3", Policy: "nfq", GameFilter: "disabled", SourceVer: "2",
	}
	res, err := Run(opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "Flowseal 9.9.9 с этой версией конвертера не проверена (проверенные: 2.0.0)") {
		t.Errorf("предупреждения: %v", res.Warnings)
	}
	if res.Flowseal != "9.9.9 (не проверена)" || !strings.Contains(res.Conf, "--lua-desync=wssize_fixer:wsize=1:scale=6") {
		t.Errorf("Flowseal=%q", res.Flowseal)
	}
	if !strings.Contains(buildReport(opts, res), "Flowseal: 9.9.9 (не проверена)") {
		t.Errorf("в REPORT нет пометки о непроверенной версии")
	}
}

// service.bat в папке нет (или в нём нет блока YouTube WS): встроенный образец 2.0.0
// и заметка об этом — не предупреждение.
func TestV2FlowsealNoServiceBat(t *testing.T) {
	for _, tc := range []struct {
		name, dir, svc string
		want           string
	}{
		{"нет файла", `../../testdata/flowseal2`, "", "service.bat папки Flowseal не найден"},
		{"нет блока WS", "", "@echo off\nset \"LOCAL_VERSION=2.0.0\"\n", "в service.bat не найдены определения YouTube WS"},
		{"строки не узнались", "", "@echo off\nset \"LOCAL_VERSION=2.0.0\"\nset \"YoutubeWSOptions=--ipcache-hostname=1\"\n",
			"в service.bat не найдены определения YouTube WS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := tc.dir
			if dir == "" {
				dir = t.TempDir()
				copyTree(t, `../../testdata/flowseal2`, dir)
				if err := os.WriteFile(filepath.Join(dir, "service.bat"), []byte(tc.svc), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			res, err := Run(Options{
				FlowsealDir: dir,
				BatFile:     filepath.Join(dir, "general (ALT13).bat"),
				Interface:   "eth3", Policy: "nfq", GameFilter: "disabled", SourceVer: "2",
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Warnings) > 0 {
				t.Errorf("предупреждения: %v", res.Warnings)
			}
			if res.WSScript != "wssize_compensate" || !strings.Contains(res.Conf, "--lua-desync=wssize:wsize=1:scale=6") {
				t.Errorf("запасный профиль не из образца 2.0.0: WSScript=%q", res.WSScript)
			}
			joined := strings.Join(res.Infos, "\n")
			if !strings.Contains(joined, tc.want) || !strings.Contains(joined, "из встроенного образца Flowseal 2.0.0) с wssize wsize=1:scale=6") {
				t.Errorf("журнал: %q", joined)
			}
		})
	}
}
