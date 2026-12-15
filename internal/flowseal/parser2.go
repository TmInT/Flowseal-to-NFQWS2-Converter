// Парсер стратегий Flowseal 2.0 (winws2.exe, ядро zapret2).
//
// Стратегии 2.0 написаны в нативном синтаксисе nfqws2: --lua-desync, --payload,
// --in-range/--out-range, шаблоны --template/--import. Конвертация здесь — почти
// pass-through, поэтому IR хранит упорядоченную цепочку позиционных аргументов
// профиля (единственные позиционные в nfqws2: --payload, --in-range, --out-range
// и сами --lua-desync), а всё непозиционное (фильтры, списки, глобальное)
// разбирается в отдельные поля.
package flowseal

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

// DetectVersion определяет версию стратегий по батнику: 2 — winws2.exe, 1 — winws.exe.
func DetectVersion(path string) (int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	text := strings.ToLower(string(data))
	switch {
	case strings.Contains(text, "winws2.exe"):
		return 2, nil
	case strings.Contains(text, "winws.exe"):
		return 1, nil
	}
	return 0, fmt.Errorf("%s: не найден запуск winws.exe/winws2.exe", path)
}

// ProfileV2 — один профиль nfqws2 (аргументы между --new, после резолва шаблонов).
type ProfileV2 struct {
	Index int
	Name  string // --name (только для отчёта; в конфиг не попадает)

	FilterTCP []string
	FilterUDP []string
	FilterL7  []string
	FilterL3  string

	HostlistFiles          []string // --hostlist (файлы Flowseal)
	HostlistDomains        []string // --hostlist-domains (инлайн-домены)
	HostlistExclude        []string // --hostlist-exclude (файлы Flowseal)
	HostlistExcludeDomains []string
	IpsetFiles             []string
	IpsetExcludeFiles      []string

	// Chain — позиционная цепочка инстансов в исходном порядке батника:
	// --payload, --in-range, --out-range, --lua-desync. Порядок в nfqws2 значим:
	// диапазонные фильтры и --payload действуют на последующие инстансы.
	Chain []string

	GamePorts bool // порты пришли из %GameFilterTCP/UDP%
}

// ParsedV2 — весь батник 2.0.
type ParsedV2 struct {
	Profiles    []ProfileV2
	Globals     []string // глобальные аргументы стартовой строки (--ipcache-*) → NFQWS_BASE_ARGS
	Inline      []string // готовые --blob=NAME:0xHEX из самого батника → NFQWS_BASE_ARGS
	InlineCode  []string // инлайн lua-код из --lua-init (без @файла) → NFQWS_BASE_ARGS hex'ом
	InlineNames []string // глобали, объявленные инлайн-кодом (ссылки на блобы)
	LuaFiles    []string // lua-файлы из --lua-init, которых нет в пакете nfqws2 (wssize-*, quic-upgrade)
	WfTCP       []string
	WfUDP       []string
	GameUsed    bool
	Warns       []string
}

// luaSkip — lua-файлы, которые встраивать в конфиг не нужно: blobs.lua заменяется
// инлайн-блобами (--blob=name:0x...), библиотеки zapret2 лежат в пакете nfqws2 на роутере.
var luaSkip = map[string]bool{
	"blobs.lua":          true,
	"zapret-lib.lua":     true,
	"zapret-antidpi.lua": true,
}

// youtubeWSModes — режимы "YouTube WS" из service.bat Flowseal 2.0.
// Общий профиль: wssize (нулевая фаза, требует --ipcache-hostname) + действие режима.
var youtubeWSModes = map[string]string{
	"ws-fake":      "--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
	"ws-disorder":  "--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero",
	"ws-disorder2": "--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero",
}

// Масштаб окна в wssize-профиле. У Flowseal scale=1: после рукопожатия скрипт
// wssize_compensate умножает окно в каждом ACK клиента (иначе сервер видит окно
// в 128 раз меньше реального и режет поток до ~2 КБ за RTT ≈ 45 КБ/с). На роутере
// ACK клиента попадают в очередь только пока соединение не ушло в аппаратный/
// программный ускоритель (Keenetic ppe — через ~0.5 с после рукопожатия) или не
// вышло за окно перехвата connbytes — компенсация обрывается, и скорость падает.
// scale=6 (типичные параметры wssize из мануала zapret2) от этого не зависит:
// без компенсации сервер видит четверть реального окна клиента, а не 1/128.
const (
	youtubeWSScaleFlowseal = "1" // дословно как в service.bat
	youtubeWSScaleRouter   = "6" // устойчивый к ускорителю и окну перехвата
)

// youtubeWSBase — общий профиль GooglevideoWS; scale — масштаб окна wssize.
func youtubeWSBase(scale string) string {
	return "--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all " +
		"--in-range=-s1 --lua-desync=wssize_first_retry --lua-desync=wssize_compensate " +
		"--in-range=x --lua-desync=wssize:wsize=1:scale=" + scale + " --payload=tls_client_hello "
}

// gameSentinel — маркер подстановки %GameFilter%: разворачивается до токенизации,
// поэтому факт «порты из Game Filter» помечается им и снимается при разборе профиля.
const gameSentinel = "\x00gamefilter\x00"

// ParseBatV2 разбирает батник Flowseal 2.0. ytws — режим YouTube WS
// (disabled|ws-fake|ws-disorder|ws-disorder2); gameTCP/gameUDP — порты Game Filter.
func ParseBatV2(path, gameTCP, gameUDP, ytws string) (*ParsedV2, error) {
	return ParseBatV2Scale(path, gameTCP, gameUDP, ytws, false)
}

// ParseBatV2Scale — ParseBatV2 с выбором масштаба окна wssize: exact=true —
// параметры Flowseal дословно (scale=1), иначе устойчивый к ускорителю роутера.
func ParseBatV2Scale(path, gameTCP, gameUDP, ytws string, exact bool) (*ParsedV2, error) {
	scale := youtubeWSScaleRouter
	if exact {
		scale = youtubeWSScaleFlowseal
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(text, "\n")

	start := -1
	for i, ln := range lines {
		l := strings.ToLower(ln)
		if strings.Contains(l, "winws2.exe") {
			start = i
			break
		}
	}
	if start < 0 {
		return nil, fmt.Errorf("%s: winws2.exe not found — это стратегия не Zapret 2.0", path)
	}

	ln := lines[start]
	k := strings.Index(strings.ToLower(ln), "winws2.exe")
	rest := strings.TrimSpace(ln[k+len("winws2.exe"):])
	rest = strings.TrimPrefix(rest, "\"")
	rest = strings.TrimSpace(rest)
	var cmd string
	if strings.HasSuffix(rest, "^") {
		// в батниках 2.0 между группами аргументов есть пустые строки —
		// склейка продолжений пропускает их и останавливается на первой
		// непустой строке без ^
		cmd = strings.TrimSpace(strings.TrimSuffix(rest, "^"))
		for i := start + 1; i < len(lines); i++ {
			t := strings.TrimSpace(lines[i])
			if t == "" {
				continue
			}
			if strings.HasSuffix(t, "^") {
				cmd += " " + strings.TrimSuffix(t, "^")
			} else {
				cmd += " " + t
				break
			}
		}
	} else {
		cmd = rest
	}

	p := &ParsedV2{}
	// Переменные service.bat разворачиваются до токенизации: %YoutubeWSProfile%
	// разворачивается в целый профиль с --new, поэтому по-токенно её не заменить.
	// Пустой режим = ws-disorder, как в service.bat Flowseal 2.0 (режим включён по
	// умолчанию: «с большей вероятностью поможет починить прогрузку видео ценой скорости»).
	if ytws == "" {
		ytws = "ws-disorder"
	}
	cmd = strings.ReplaceAll(cmd, "%BIN%", "")
	cmd = strings.ReplaceAll(cmd, "%LISTS%", "")
	cmd = strings.ReplaceAll(cmd, "%LUA%", "")
	cmd = strings.ReplaceAll(cmd, "%GameFilterTCP%", gameSentinel+gameTCP)
	cmd = strings.ReplaceAll(cmd, "%GameFilterUDP%", gameSentinel+gameUDP)
	if ytws == "disabled" {
		cmd = strings.ReplaceAll(cmd, "%YoutubeWSOptions%", "")
		cmd = strings.ReplaceAll(cmd, "%YoutubeWSProfile%", "")
	} else {
		act, ok := youtubeWSModes[ytws]
		if !ok {
			return nil, fmt.Errorf("неизвестный режим YouTube WS: %s", ytws)
		}
		// --wf-tcp-empty — параметр WinDivert (только Windows), на роутере не нужен
		cmd = strings.ReplaceAll(cmd, "%YoutubeWSOptions%",
			`--ipcache-hostname=1 --lua-init=@"..\lua\wssize-compensate.lua" --lua-init=@"..\lua\wssize-retry.lua"`)
		cmd = strings.ReplaceAll(cmd, "%YoutubeWSProfile%",
			youtubeWSBase(scale)+act+" --blob=gz:0x00000000 --new")
	}

	toks := tokenize(cmd)

	// ---- разделение на профили ----
	// Первый сегмент (до первого --new) — тоже профиль: в батниках Flowseal 2.0
	// это шаблон --template=i. Глобальные аргументы (wf-*, --blob, --lua-init,
	// --ipcache-*) узнаются по имени и собираются на уровне батника из любого места.
	type rawProf struct {
		toks      []string
		imports   []string
		template  string
		isTempl   bool
		gamePorts bool
	}
	var raws []*rawProf
	cur := &rawProf{}
	flush := func() {
		if len(cur.toks) == 0 && !cur.isTempl && len(cur.imports) == 0 && cur.template == "" {
			return
		}
		raws = append(raws, cur)
		cur = &rawProf{}
	}
	gameVar := func(tok string) bool { return strings.Contains(tok, gameSentinel) }
	for _, tok := range toks {
		raw := tok
		tok = strings.Trim(tok, "\"")
		if tok == "--new" {
			flush()
			continue
		}
		if tok == "" {
			continue
		}
		name, val := splitArg(tok)
		switch name {
		// глобальный scope (в nfqws2 действует на весь запуск)
		case "wf-tcp-out":
			p.WfTCP = addPorts(p.WfTCP, strings.ReplaceAll(val, gameSentinel, ""))
		case "wf-udp-out":
			p.WfUDP = addPorts(p.WfUDP, strings.ReplaceAll(val, gameSentinel, ""))
		case "wf-tcp", "wf-udp", "wf-icmp", "wf-ip", "wf-tcp-empty", "wf-raw", "wf-filter-lan", "wf-filter-loopback":
			// только Windows (WinDivert): порты учтены выше, остальное роутеру не нужно
		case "lua-init":
			base := strings.Trim(strings.TrimSpace(val), "\"")
			if strings.HasPrefix(base, "@") {
				// ссылка на lua-файл
				name := baseName(val)
				if luaSkip[name] {
					continue
				}
				p.LuaFiles = append(p.LuaFiles, name)
				continue
			}
			// инлайн lua-код (в EXP: zero256=string.rep(string.char(0),256)):
			// выполняется на роутере через loadstring; объявленное имя — блоб
			if m := reLuaAssign.FindStringSubmatch(base); m != nil {
				p.InlineCode = append(p.InlineCode, base)
				p.InlineNames = append(p.InlineNames, m[1])
				continue
			}
			p.Warns = append(p.Warns, "непонятный --lua-init («"+base+"») — пропущен")
		case "blob":
			if !reInlineBlob.MatchString(val) {
				p.Warns = append(p.Warns, "блоб "+raw+" не в форме NAME:0xHEX — пропущен")
				continue
			}
			p.Inline = append(p.Inline, "--blob="+val)
		case "ipcache-hostname", "ipcache-lifetime":
			p.Globals = append(p.Globals, tok)
		// профильный scope
		case "template":
			cur.isTempl = true
			cur.template = val
		case "import":
			cur.imports = append(cur.imports, val)
		default:
			if gameVar(raw) {
				cur.gamePorts = true
			}
			cur.toks = append(cur.toks, tok)
		}
	}
	flush()

	// ---- резолв шаблонов: --import разворачивается в месте указания ----
	byName := map[string]*rawProf{}
	for _, r := range raws {
		if r.template != "" {
			byName[r.template] = r
		}
	}
	var resolve func(r *rawProf, depth int) []*rawProf
	resolve = func(r *rawProf, depth int) []*rawProf {
		if depth > 8 {
			return []*rawProf{r}
		}
		var out []*rawProf
		for _, imp := range r.imports {
			if t, ok := byName[imp]; ok && t != r {
				out = append(out, resolve(t, depth+1)...)
			}
		}
		out = append(out, r)
		return out
	}

	p2 := &ParsedV2{Globals: p.Globals, Inline: p.Inline, InlineCode: p.InlineCode,
		InlineNames: p.InlineNames, LuaFiles: p.LuaFiles,
		WfTCP: p.WfTCP, WfUDP: p.WfUDP, GameUsed: false, Warns: p.Warns}
	for _, r := range raws {
		if r.isTempl && r.template != "" {
			continue // шаблон сам по себе профилем не становится
		}
		merged := &rawProf{}
		for _, part := range resolve(r, 0) {
			merged.toks = append(merged.toks, part.toks...)
			merged.gamePorts = merged.gamePorts || part.gamePorts
		}
		if prof := parseProfileV2(len(p2.Profiles)+1, merged.toks, merged.gamePorts, &p2.Warns); prof != nil {
			p2.Profiles = append(p2.Profiles, *prof)
		}
	}
	for i := range p2.Profiles {
		if p2.Profiles[i].GamePorts {
			p2.GameUsed = true
		}
	}
	return p2, nil
}

var reInlineBlob = regexp.MustCompile(`^[A-Za-z0-9_]+:0x[0-9a-fA-F]*$`)

// reLuaAssign — инлайн lua-код вида "ИМЯ=выражение" (объявление блоба кодом).
var reLuaAssign = regexp.MustCompile(`^([A-Za-z0-9_]+)=`)

// parseProfileV2 разбирает токены одного профиля: непозиционное — в поля,
// позиционное (--payload/--in-range/--out-range/--lua-desync) — в Chain.
func parseProfileV2(index int, toks []string, gamePorts bool, warns *[]string) *ProfileV2 {
	pr := &ProfileV2{Index: index, GamePorts: gamePorts}
	// снять маркер Game Filter со значений фильтров
	for i, tok := range toks {
		if strings.Contains(tok, gameSentinel) {
			pr.GamePorts = true
			toks[i] = strings.ReplaceAll(tok, gameSentinel, "")
		}
	}
	for _, tok := range toks {
		name, val := splitArg(tok)
		switch name {
		case "name":
			pr.Name = strings.Trim(val, "\"")
		case "filter-tcp":
			pr.FilterTCP = append(pr.FilterTCP, splitList(val)...)
		case "filter-udp":
			pr.FilterUDP = append(pr.FilterUDP, splitList(val)...)
		case "filter-l7":
			pr.FilterL7 = append(pr.FilterL7, splitList(val)...)
		case "filter-l3":
			pr.FilterL3 = val
		case "hostlist":
			pr.HostlistFiles = append(pr.HostlistFiles, val)
		case "hostlist-domains":
			pr.HostlistDomains = append(pr.HostlistDomains, splitList(val)...)
		case "hostlist-exclude":
			pr.HostlistExclude = append(pr.HostlistExclude, val)
		case "hostlist-exclude-domains":
			pr.HostlistExcludeDomains = append(pr.HostlistExcludeDomains, splitList(val)...)
		case "ipset":
			pr.IpsetFiles = append(pr.IpsetFiles, val)
		case "ipset-exclude":
			pr.IpsetExcludeFiles = append(pr.IpsetExcludeFiles, val)
		case "payload", "in-range", "out-range", "lua-desync":
			pr.Chain = append(pr.Chain, tok)
		default:
			*warns = append(*warns, fmt.Sprintf("профиль %d: параметр %s не поддерживается конвертером — пропущен", index, tok))
		}
	}
	if len(pr.Chain) == 0 && len(pr.FilterTCP) == 0 && len(pr.FilterUDP) == 0 {
		return nil // пустой профиль (шаблон без имени и т.п.)
	}
	return pr
}

// baseName — имя файла из ссылки --lua-init=@"..\lua\name.lua".
func baseName(v string) string {
	v = strings.Trim(strings.TrimSpace(v), "\"@")
	v = strings.ReplaceAll(v, "\\", "/")
	if i := strings.LastIndex(v, "/"); i >= 0 {
		v = v[i+1:]
	}
	return strings.ToLower(v)
}
