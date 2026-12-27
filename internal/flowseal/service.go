package flowseal

// service.bat папки Flowseal: версия и определения "YouTube WS". Стратегии 2.0
// (general*.bat) содержат литералы %YoutubeWSOptions% и %YoutubeWSProfile% — их
// разворачивает service.bat при запуске. Конвертер берёт определения оттуда же,
// чтобы повторять ту версию Flowseal, которая лежит у пользователя, а не ту,
// с которой он был собран.

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// WSMode — режим "YouTube WS": одна строка `call :youtube_ws_mode` из service.bat.
type WSMode struct {
	Name    string // disabled | ws-fake | ws-disorder | ws-disorder2
	Actions string // действия режима — подставляются в профиль на место %YoutubeWSActions%
	Extra   string // глобальный аргумент режима — добавляется к YoutubeWSOptions
}

// WSDefs — определения "YouTube WS" из service.bat: то, что Flowseal подставляет
// в стратегию на место %YoutubeWSOptions% и %YoutubeWSProfile%.
type WSDefs struct {
	Options string   // YoutubeWSOptions (Windows-параметры отсекает разбор батника)
	Profile string   // YoutubeWSProfile с местом под %YoutubeWSActions%
	Modes   []WSMode // в порядке service.bat
}

// Mode — режим по имени (без учёта регистра, как `/i` в service.bat).
func (d *WSDefs) Mode(name string) (WSMode, bool) {
	for _, m := range d.Modes {
		if strings.EqualFold(m.Name, name) {
			return m, true
		}
	}
	return WSMode{}, false
}

// ModeNames — режимы через запятую (для сообщений об ошибке).
func (d *WSDefs) ModeNames() string {
	names := make([]string, len(d.Modes))
	for i, m := range d.Modes {
		names[i] = m.Name
	}
	return strings.Join(names, ", ")
}

// Keeper — что в профиле восстанавливает скорость после обрезки окна: wssize_fixer
// (штатная функция zapret2, Flowseal после 18.12.2026) или wssize_compensate
// (свой lua-файл Flowseal 2.0.0). "" — в профиле нет ни того, ни другого.
func (d *WSDefs) Keeper() string {
	for _, k := range []string{"wssize_fixer", "wssize_compensate"} {
		if strings.Contains(d.Profile, "--lua-desync="+k) {
			return k
		}
	}
	return ""
}

// Service — что конвертер читает из service.bat папки Flowseal.
type Service struct {
	Version string  // LOCAL_VERSION; "" — строки нет
	WS      *WSDefs // nil — определений YouTube WS нет (стратегии 1.x или формат не узнался)
}

// builtinWS — определения YouTube WS из service.bat релиза Flowseal 2.0.0: запасной
// вариант, когда service.bat в папке нет или его строки не узнались.
// TestBuiltinWSMatchesRelease следит, чтобы копия не разошлась с макетом релиза.
var builtinWS = WSDefs{
	Options: `--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@"..\lua\wssize-compensate.lua" --lua-init=@"..\lua\wssize-retry.lua"`,
	Profile: `--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all ` +
		`--in-range=-s1 --lua-desync=wssize_first_retry --lua-desync=wssize_compensate --in-range=x ` +
		`--lua-desync=wssize:wsize=1:scale=1 --payload=tls_client_hello %YoutubeWSActions% --new`,
	Modes: []WSMode{
		{Name: "disabled"},
		{Name: "ws-fake", Actions: "--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero", Extra: "--blob=gz:0x00000000"},
		{Name: "ws-disorder", Actions: "--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero"},
		{Name: "ws-disorder2", Actions: "--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero"},
	},
}

// BuiltinWS — копия встроенных определений YouTube WS (Flowseal 2.0.0).
func BuiltinWS() *WSDefs {
	d := builtinWS
	d.Modes = append([]WSMode(nil), builtinWS.Modes...)
	return &d
}

// verifiedVersions — версии Flowseal линии 2.x, с которыми сверен конвертер: папка
// релиза целиком (стратегии, service.bat, lua) прогоняется через тесты. Вышла новая
// версия — сверить service.bat и стратегии с предыдущей, при необходимости
// адаптировать конвертер, выпустить релиз и добавить версию сюда.
var verifiedVersions = map[string]bool{
	"2.0.0": true,
}

// Verified — версия Flowseal есть среди сверенённых.
func Verified(version string) bool { return version != "" && verifiedVersions[version] }

// VerifiedList — сверенённые версии через запятую (для сообщений).
func VerifiedList() string {
	out := make([]string, 0, len(verifiedVersions))
	for v := range verifiedVersions {
		out = append(out, v)
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

var (
	reSvcVersion = regexp.MustCompile(`(?im)^[ \t]*set[ \t]+"LOCAL_VERSION=([^"]*)"[ \t]*$`)
	reSvcOptions = regexp.MustCompile(`(?im)^[ \t]*set[ \t]+"YoutubeWSOptions=(.*)"[ \t]*$`)
	reSvcProfile = regexp.MustCompile(`(?im)^[ \t]*set[ \t]+"YoutubeWSProfile=(.*)"[ \t]*$`)
	reSvcWSMode  = regexp.MustCompile(`(?im)^[ \t]*call[ \t]+:youtube_ws_mode[ \t]+(.+?)[ \t]*$`)
)

// ReadService читает service.bat из папки Flowseal. nil — файла нет или не читается.
func ReadService(dir string) *Service {
	if dir == "" {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(dir, "service.bat"))
	if err != nil {
		// на чувствительной к регистру файловой системе имя может быть в другом регистре
		if alt := serviceBatName(dir); alt != "" {
			data, err = os.ReadFile(alt)
		}
		if err != nil {
			return nil
		}
	}
	return parseService(string(data))
}

func serviceBatName(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if !e.IsDir() && strings.EqualFold(e.Name(), "service.bat") {
			return filepath.Join(dir, e.Name())
		}
	}
	return ""
}

func parseService(text string) *Service {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	svc := &Service{}
	if m := reSvcVersion.FindStringSubmatch(text); m != nil {
		svc.Version = strings.TrimSpace(m[1])
	}
	defs := &WSDefs{}
	for _, m := range reSvcWSMode.FindAllStringSubmatch(text, -1) {
		args := splitCmdArgs(m[1])
		if len(args) == 0 {
			continue
		}
		mode := WSMode{Name: args[0]}
		if len(args) > 1 {
			mode.Actions = args[1]
		}
		if len(args) > 2 {
			mode.Extra = args[2]
		}
		defs.Modes = append(defs.Modes, mode)
	}
	// в начале блока переменные обнуляются — берётся последняя непустая строка
	for _, m := range reSvcOptions.FindAllStringSubmatch(text, -1) {
		if v := strings.TrimSpace(m[1]); v != "" {
			defs.Options = v
		}
	}
	for _, m := range reSvcProfile.FindAllStringSubmatch(text, -1) {
		if v := strings.TrimSpace(m[1]); v != "" {
			defs.Profile = v
		}
	}
	if defs.Options != "" && defs.Profile != "" && len(defs.Modes) > 0 {
		svc.WS = defs
	}
	return svc
}

// splitCmdArgs — аргументы командной строки cmd: слова по пробелам, `"…"` — целиком.
func splitCmdArgs(s string) []string {
	var out []string
	for len(s) > 0 {
		s = strings.TrimLeft(s, " \t")
		if s == "" {
			break
		}
		if s[0] == '"' {
			i := strings.IndexByte(s[1:], '"')
			if i < 0 {
				out = append(out, s[1:])
				break
			}
			out = append(out, s[1:1+i])
			s = s[2+i:]
			continue
		}
		i := strings.IndexAny(s, " \t")
		if i < 0 {
			out = append(out, s)
			break
		}
		out = append(out, s[:i])
		s = s[i:]
	}
	return out
}
