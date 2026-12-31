// Конвертация стратегий Flowseal 2.0 (winws2.exe, синтаксис zapret2) в конфиг
// nfqws2-keenetic. Стратегии 2.0 уже написаны в целевом формате, поэтому здесь
// pass-through: упорядоченные цепочки инстансов (--payload/--in-range/--out-range/
// --lua-desync) переносятся как есть, шаблоны --template/--import разворачиваются
// на этапе парсинга, блобы инлайнятся hex'ом (blobs.lua на роутере не нужен),
// lua-файлы Flowseal (wssize-*, quic-upgrade) встраиваются hex-строками.
package convert

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"f2n/internal/flowseal"
)

// ytwsLabel — подпись режима YouTube WS для REPORT.
func ytwsLabel(m string) string {
	switch m {
	case "ws-fake":
		return "ws-fake (wssize + fake + multidisorder)"
	case "ws-disorder":
		return "ws-disorder (wssize + multidisorder)"
	case "ws-disorder2":
		return "ws-disorder2 (wssize + multidisorder 2)"
	}
	return m
}

// reBlobsLua — строка таблицы blobs.lua: IDENT = "файл.bin".
var reBlobsLua = regexp.MustCompile(`(?m)^\s*([A-Za-z0-9_]+)\s*=\s*"([^"]+)"`)

// reLuaFunc — объявление функции в lua-файле Flowseal (для связи файл → функции).
var reLuaFunc = regexp.MustCompile(`(?m)^function\s+([A-Za-z0-9_]+)\s*\(`)

// reChainBlobParams — параметры инстанса, ссылающиеся на блоб по имени.
var reChainBlobParams = regexp.MustCompile(`\b(?:blob|seqovl_pattern|pattern)=([^:]*)`)

// builtinBlobs — блобы, встроенные в бинарник nfqws2, объявлять не нужно.
var builtinBlobs = map[string]bool{
	"fake_default_tls": true,
}

// flowsealLuaFns — известные функции lua-файлов Flowseal; нужны, когда файл
// не прочитался: инстансы этих функций выбрасываются (иначе nfqws2 не стартует —
// --lua-desync резолвит функцию при запуске).
var flowsealLuaFns = map[string][]string{
	"wssize-compensate.lua": {"wssize_compensate"},
	"wssize-retry.lua":      {"wssize_first_retry"},
	"quic-upgrade.lua":      {"quic_upgrade"},
}

type slot2 struct {
	p      *flowseal.ProfileV2
	mapped []string // цепочка инстансов после резолва блобов
	core   string   // сигнатура цепочки (сравнение при свёртывании ipset)
	kind   string
}

// runV2 — конвертация стратегий Flowseal 2.0. svc — service.bat папки Flowseal
// (версия и определения YouTube WS); nil — файла нет, берётся встроенный образец 2.0.0.
func runV2(opts Options, res *Result, svc *flowseal.Service) (*Result, error) {
	rl := defaultRouterLists()

	gameTCP, gameUDP := gamePortsOf(opts)
	if opts.GameFilter != "disabled" {
		res.Infos = append(res.Infos, "Game Filter включён ("+opts.GameFilter+") — порты 1024-65535 добавлены в очереди и стратегии")
	}
	res.Source = "zapret2 (winws2.exe)"
	ytws := opts.YoutubeWS
	if ytws == "" {
		ytws = "ws-disorder" // режим по умолчанию Flowseal 2.0
	}
	// wsDefs — определения YouTube WS; wsFrom — откуда они, для журнала
	var wsDefs *flowseal.WSDefs
	wsFrom := "из встроенного образца Flowseal 2.0.0"
	if svc != nil && svc.WS != nil {
		wsDefs = svc.WS
		wsFrom = "из service.bat Flowseal"
	}
	// Чем профиль восстанавливает скорость после обрезки окна (wssize_compensate у
	// Flowseal 2.0.0, wssize_fixer позже) — от этого зависят пояснения в журнале и REPORT.
	var k wsKeeperText
	if ytws != "disabled" {
		keeper := wsDefs
		if keeper == nil {
			keeper = flowseal.BuiltinWS()
		}
		res.WSScript = keeper.Keeper()
		k = wsKeeper(res)
		if res.WSScript == "wssize_fixer" {
			res.Infos = append(res.Infos, "wssize_fixer появился в zapret2 v1.0.9 - на роутере нужен пакет nfqws2-keenetic 1.5.4 или новее (при установке конвертер проверит это до записи конфига)")
		}
	}
	switch {
	case ytws == "disabled":
		res.Infos = append(res.Infos, "YouTube WS: выключен — googlevideo обрабатывает общий профиль стратегии, скорость не ограничивается; если видео грузится медленно, включите режим (-ytws ws-disorder)")
	case opts.YoutubeWSExact:
		res.Infos = append(res.Infos, "YouTube WS: "+ytwsLabel(ytws)+" — профиль GooglevideoWS с параметрами Flowseal дословно (wsize=1:scale=1)")
		res.Infos = append(res.Infos, "YouTube WS (точный режим): требует выключенного ускорителя роутера (Keenetic: no ppe) и "+k.full+", иначе googlevideo режется до ~45 КБ/с")
	default:
		res.Infos = append(res.Infos, "YouTube WS: "+ytwsLabel(ytws)+" — профиль GooglevideoWS ("+wsFrom+") с "+k.scale+" wsize=1:scale=6 (вместо scale=1 у Flowseal: на роутере так профиль не режется ускорителем Keenetic и окном перехвата) и --ipcache-hostname; для полной скорости при мягком провайдере — -ytws disabled")
	}

	parsed, err := flowseal.ParseBatV2Defs(opts.BatFile, gameTCP, gameUDP, ytws, opts.YoutubeWSExact, wsDefs)
	if err != nil {
		return nil, err
	}
	res.Warnings = append(res.Warnings, parsed.Warns...)

	// ---- блобы: blobs.lua (имя → файл в bin/) ----
	blobFiles, err := parseBlobsLua(filepath.Join(opts.FlowsealDir, "lua", "blobs.lua"))
	if err != nil {
		res.Warnings = append(res.Warnings, "blobs.lua не разобран: "+err.Error())
		blobFiles = map[string]string{}
	}
	blobs := newBlobStore(filepath.Join(opts.FlowsealDir, "bin"))
	// имена блобов, объявленных самим батником (--blob=NAME:0x... включая gz
	// из режима YouTube WS, и lua-кодом --lua-init=NAME=выражение): ссылки
	// на них разрешимы без blobs.lua
	inlineNames := map[string]bool{}
	for _, b := range parsed.Inline {
		if name, rest, found := strings.Cut(strings.TrimPrefix(b, "--blob="), ":"); found && rest != "" {
			inlineNames[name] = true
		}
	}
	for _, n := range parsed.InlineNames {
		inlineNames[n] = true
	}
	// инлайн lua-код встраивается hex'ом (пробелы/кавычки в конфиге недопустимы)
	var inlineCodeInits []string
	for _, code := range parsed.InlineCode {
		inlineCodeInits = append(inlineCodeInits,
			"assert(loadstring(parse_hex('"+hex.EncodeToString([]byte(code))+"')))()")
	}
	// lua-файлы Flowseal встраиваются hex'ом; если файл не прочитался — инстансы
	// его функций выбрасываются (иначе nfqws2 не стартует: --lua-desync резолвит
	// функцию при запуске)
	var inits []string
	var missingFns []string
	haveLua := map[string]bool{}
	readLua := func(name string) (string, []string, error) {
		p := filepath.Join(opts.FlowsealDir, "lua", name)
		data, err := os.ReadFile(p)
		if err != nil {
			return "", nil, err
		}
		src := strings.ReplaceAll(string(data), "\r\n", "\n")
		var fns []string
		for _, m := range reLuaFunc.FindAllStringSubmatch(src, -1) {
			fns = append(fns, m[1])
		}
		init := "assert(loadstring(parse_hex('" + hex.EncodeToString([]byte(src)) + "')))()"
		return init, fns, nil
	}
	for _, name := range parsed.LuaFiles {
		if haveLua[name] {
			continue
		}
		haveLua[name] = true
		init, _, err := readLua(name)
		if err != nil {
			known, ok := flowsealLuaFns[name]
			if !ok {
				known = nil
			}
			missingFns = append(missingFns, known...)
			res.Warnings = append(res.Warnings, fmt.Sprintf("lua-файл %s не прочитан (%v) — зависящие от него инстансы выброшены", name, err))
			continue
		}
		inits = append(inits, init)
	}

	// ---- классификация слотов (структура как в v1: фильтры/списки уже в IR) ----
	slots := make([]slot2, len(parsed.Profiles))
	for i := range parsed.Profiles {
		slots[i].p = &parsed.Profiles[i]
	}
	hasDomainList := func(p *flowseal.ProfileV2) bool {
		return len(p.HostlistFiles) > 0 || len(p.HostlistDomains) > 0
	}
	isIpset := func(p *flowseal.ProfileV2) bool { return len(p.IpsetFiles) > 0 }
	hasPort := func(list []string, port string) bool {
		for _, v := range list {
			if v == port {
				return true
			}
		}
		return false
	}
	var quicMain, tcpMain, udpMain *slot2
	dormant := 0 // игровые профили без портов (см. gameProfileDormant)
	for i := range slots {
		sp := &slots[i]
		p := sp.p
		isQuicShape := (hasPort(p.FilterUDP, "443") || (hasPort(p.FilterL7, "quic") && len(p.FilterUDP) == 0)) && hasDomainList(p)
		switch {
		case gameProfileDormant(p.GamePorts, len(p.FilterTCP), len(p.FilterUDP)):
			sp.kind = "dropped"
			dormant++
		case isIpset(p) && !hasDomainList(p):
			sp.kind = "ipset-cand"
		case isQuicShape:
			sp.kind = "quic-main"
			quicMain = sp // последний выигрывает
		case hasPort(p.FilterTCP, "443") && hasDomainList(p):
			sp.kind = "tcp-main"
			tcpMain = sp
		case len(p.FilterUDP) > 0:
			if udpMain == nil {
				sp.kind = "udp-main"
				udpMain = sp
			} else {
				sp.kind = "custom"
			}
		default:
			sp.kind = "custom"
		}
	}
	if dormant > 0 && opts.GameFilter != "disabled" {
		res.Infos = append(res.Infos, gameFilterOtherNote(opts.GameFilter))
	}
	// понижение не-последних главных — как в v1: профиль уходит в CUSTOM с инлайн-доменами
	for i := range slots {
		sp := &slots[i]
		switch sp.kind {
		case "quic-main":
			if sp != quicMain {
				sp.kind = "custom"
				res.Infos = append(res.Infos, fmt.Sprintf("профиль %d (%s): несколько общих QUIC-профилей — не последний перенесён в CUSTOM с инлайн-доменами", sp.p.Index, sp.p.Name))
			}
		case "tcp-main":
			if sp != tcpMain {
				sp.kind = "custom"
				res.Infos = append(res.Infos, fmt.Sprintf("профиль %d (%s): отдельный список доменов — перенесён в CUSTOM с инлайн-доменами", sp.p.Index, sp.p.Name))
			}
		}
	}

	// ---- маппинг выживших профилей: резолв блобов, guard отсутствующих lua,
	// замена ip_id=zero выбранным режимом ----
	ipidN := 0
	mapChain := func(sp *slot2) {
		var out []string
		for _, tok := range sp.p.Chain {
			name, val := splitArg2(tok)
			if name == "lua-desync" {
				fn, _, _ := strings.Cut(val, ":")
				if luaMissing(missingFns, fn) {
					res.Warnings = append(res.Warnings,
						fmt.Sprintf("профиль %d (%s): функция %s из непрочитанного lua-файла — инстанс выброшен",
							sp.p.Index, sp.p.Name, fn))
					continue
				}
				// блобы инстанса: если имя неизвестно и не встроенное — инстанс выбрасывается
				// (nfqws2 при старте не находит глобаль и не поднимется)
				if bn, ok := unresolvedBlob(val, blobFiles, blobs, inlineNames); !ok {
					res.Warnings = append(res.Warnings,
						fmt.Sprintf("профиль %d (%s): блоб %s не найден (blobs.lua/bin/) — инстанс %s выброшен",
							sp.p.Index, sp.p.Name, bn, fn))
					continue
				}
				// заменяются и инстансы профиля YouTube WS: он приходит из service.bat,
				// руками в батнике стратегии его не поправить
				if ipid := opts.ipid(); ipid != "" {
					if nv, ok := rewriteIpID(val, ipid); ok {
						tok = "--lua-desync=" + nv
						ipidN++
					}
				}
			}
			out = append(out, tok)
		}
		sp.mapped = out
		sp.core = strings.Join(out, "\n")
	}
	for i := range slots {
		if slots[i].kind != "dropped" {
			mapChain(&slots[i])
		}
	}
	noteIpID(res, opts.ipid(), ipidN)

	// ---- свёртывание ipset-кандидатов, совпадающих с главным профилем ----
	ipsetFold := false
	for i := range slots {
		sp := &slots[i]
		if sp.kind != "ipset-cand" {
			continue
		}
		switch {
		case quicMain != nil && hasPort(sp.p.FilterUDP, "443") && sp.core == quicMain.core:
			ipsetFold = true
			sp.kind = "ipset-folded-quic"
		case tcpMain != nil && hasPort(sp.p.FilterTCP, "443") && sp.core == tcpMain.core:
			ipsetFold = true
			sp.kind = "ipset-folded-tcp"
		default:
			sp.kind = "custom"
		}
	}

	if tcpMain == nil {
		res.Infos = append(res.Infos, "в пресете нет общего TCP-профиля со списком доменов — NFQWS_ARGS пуст, TCP обрабатывают профили CUSTOM")
	}
	if quicMain == nil {
		res.Infos = append(res.Infos, "в пресете нет общего QUIC-профиля — NFQWS_ARGS_QUIC пуст")
	}

	filterArgs := func(p *flowseal.ProfileV2) []string {
		var out []string
		if len(p.FilterTCP) > 0 {
			out = append(out, "--filter-tcp="+strings.Join(p.FilterTCP, ","))
		}
		if len(p.FilterUDP) > 0 {
			out = append(out, "--filter-udp="+strings.Join(p.FilterUDP, ","))
		}
		if len(p.FilterL7) > 0 {
			out = append(out, "--filter-l7="+strings.Join(p.FilterL7, ","))
		}
		if p.FilterL3 != "" {
			out = append(out, "--filter-l3="+p.FilterL3)
		}
		return out
	}
	domainArgs := func(p *flowseal.ProfileV2) []string {
		var out []string
		if len(p.HostlistDomains) > 0 {
			out = append(out, "--hostlist-domains="+strings.Join(p.HostlistDomains, ","))
		}
		if len(p.HostlistExcludeDomains) > 0 {
			out = append(out, "--hostlist-exclude-domains="+strings.Join(p.HostlistExcludeDomains, ","))
		}
		return out
	}

	// ---- сборка конфига ----
	var conf strings.Builder
	fmt.Fprintf(&conf, "# Converted by %s from Flowseal profile: %s (zapret2)\n\n", toolVersion, filepath.Base(opts.BatFile))
	fmt.Fprintf(&conf, "ISP_INTERFACE='%s'\n\n", opts.Interface)

	var base []string
	base = append(base,
		"--fastpath-workaround=auto",
		"--lua-init=@/opt/etc/nfqws2/lua/zapret-lib.lua",
		"--lua-init=@/opt/etc/nfqws2/lua/zapret-antidpi.lua")
	// lua-код Flowseal (инлайн-код, wssize-*, quic-upgrade) встраивается hex'ом —
	// на роутере файлов нет, в пакете nfqws2 только штатные библиотеки
	for _, x := range inlineCodeInits {
		base = append(base, "--lua-init="+x)
	}
	for _, x := range inits {
		base = append(base, "--lua-init="+x)
	}
	// блобы: инлайнятся hex'ом, конфиг самодостаточен
	base = append(base, parsed.Inline...)
	base = append(base, blobs.inline()...)
	base = append(base, parsed.Globals...)
	fmt.Fprintf(&conf, "NFQWS_BASE_ARGS=\"%s\"\n", indentLines(strings.Join(base, "\n")))

	emitSlot := func(label string, sp *slot2) {
		v := ""
		if sp != nil {
			all := append(filterArgs(sp.p), domainArgs(sp.p)...)
			all = append(all, sp.mapped...)
			v = strings.Join(all, "\n")
		}
		fmt.Fprintf(&conf, "%s=\"%s\"\n", label, indentLines(v))
	}
	emitSlot("NFQWS_ARGS", tcpMain)
	emitSlot("NFQWS_ARGS_QUIC", quicMain)
	emitSlot("NFQWS_ARGS_UDP", udpMain)

	conf.WriteString("# Режимы работы со списками доменов (workflow NFQWS2 — не изменять).\n")
	conf.WriteString("# Все режимы учитывают exclude.list и ipset_exclude.list (как в стоке nfqws2-keenetic)\n")
	conf.WriteString("MODE_LIST=\"--hostlist=/opt/etc/nfqws2/lists/user.list\"\n\n")
	conf.WriteString("MODE_ALL=\"--hostlist-exclude=/opt/etc/nfqws2/lists/exclude.list --ipset-exclude=/opt/etc/nfqws2/lists/ipset_exclude.list\"\n\n")
	conf.WriteString("MODE_AUTO=\"$MODE_LIST --hostlist-auto=/opt/etc/nfqws2/lists/auto.list --hostlist-auto-debug=/opt/var/log/nfqws2.log $MODE_ALL\"\n\n")
	conf.WriteString("NFQWS_EXTRA_ARGS=\"$MODE_AUTO\"\n")

	if ipsetFold {
		fmt.Fprintf(&conf, "NFQWS_ARGS_IPSET=\"--ipset=%s --ipset-exclude=%s\"\n", rl.Ipset, rl.IpsetExclude)
	} else {
		conf.WriteString("NFQWS_ARGS_IPSET=\"\"\n")
	}

	var custLines []string
	for i := range slots {
		sp := &slots[i]
		if sp.kind != "custom" {
			continue
		}
		la, lw := listArgsV2(sp.p, opts.FlowsealDir, rl)
		res.Warnings = append(res.Warnings, lw...)
		line := append(filterArgs(sp.p), la...)
		line = append(line, sp.mapped...)
		if len(line) == 0 {
			continue
		}
		if len(custLines) > 0 {
			custLines = append(custLines, "--new")
		}
		custLines = append(custLines, strings.Join(line, "\n"))
	}
	if len(custLines) > 0 {
		fmt.Fprintf(&conf, "\nNFQWS_ARGS_CUSTOM=\"%s\"\n", indentLines(strings.Join(custLines, "\n")))
	} else {
		conf.WriteString("\nNFQWS_ARGS_CUSTOM=\"\"\n")
	}

	fmt.Fprintf(&conf, "\nIPV6_ENABLED=1\nTCP_PORTS=%s\nUDP_PORTS=%s\n\n", strings.Join(parsed.WfTCP, ","), strings.Join(parsed.WfUDP, ","))
	fmt.Fprintf(&conf, "POLICY_NAME='%s'\nPOLICY_EXCLUDE=0\n\n", opts.Policy)
	conf.WriteString("LOG_LEVEL=0\nLOG_DEBUG_PATH=\"\"\n\nNFQUEUE_NUM=300\nUSER=nobody\nCONFIG_VERSION=1\n")
	res.Conf = conf.String()

	// ---- таблица слотов ----
	for i := range slots {
		sp := &slots[i]
		res.SlotTable = append(res.SlotTable, fmt.Sprintf("| %d | %s | %s |", sp.p.Index, describeProfileV2(sp.p), sp.kind))
	}
	return res, nil
}

// listArgsV2 переписывает списковые аргументы custom-профиля в роутерные
// (файлы Flowseal → штатные списки/инлайн-домены), позиция не важна —
// все списковые аргументы непозиционные.
func listArgsV2(p *flowseal.ProfileV2, flowsealDir string, rl routerLists) ([]string, []string) {
	var out, w []string
	emit := func(a string) {
		for _, e := range out {
			if e == a {
				return // Flowseal повторяет один и тот же exclude дважды (.txt + .user)
			}
		}
		out = append(out, a)
	}
	for range p.IpsetFiles {
		emit("--ipset=" + rl.Ipset)
	}
	for range p.IpsetExcludeFiles {
		emit("--ipset-exclude=" + rl.IpsetExclude)
	}
	for _, f := range p.HostlistFiles {
		domains, err := domainListFromFile(flowsealDir, f)
		if err != nil {
			w = append(w, fmt.Sprintf("профиль %d: список %s не прочитан (%v) — аргумент пропущен", p.Index, filepath.Base(f), err))
			continue
		}
		if len(domains) == 0 {
			continue
		}
		out = append(out, "--hostlist-domains="+strings.Join(domains, ","))
	}
	for _, d := range p.HostlistDomains {
		emit("--hostlist-domains=" + d)
	}
	if len(p.HostlistExcludeDomains) > 0 {
		emit("--hostlist-exclude-domains=" + strings.Join(p.HostlistExcludeDomains, ","))
	}
	for range p.HostlistExclude {
		emit("--hostlist-exclude=" + rl.Exclude)
	}
	return out, w
}

// parseBlobsLua разбирает таблицу blobs.lua: имя блоба → файл в bin/.
func parseBlobsLua(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, m := range reBlobsLua.FindAllStringSubmatch(strings.ReplaceAll(string(data), "\r\n", "\n"), -1) {
		out[m[1]] = m[2]
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("таблица блобов пуста")
	}
	return out, nil
}

// resolveBlob регистрирует ссылку на блоб: имя из blobs.lua → чтение bin-файла.
// Возвращает true, если ссылка разрешима (зарегистрирована, встроенная, объявлена
// в батнике или hex).
func resolveBlob(name string, blobFiles map[string]string, blobs *blobStore, inlineNames map[string]bool) bool {
	if name == "" || strings.HasPrefix(name, "0x") || builtinBlobs[name] || inlineNames[name] {
		return true // hex и встроенные блобы nfqws2 уходят в конфиг как есть
	}
	if _, ok := blobs.blobs[name]; ok {
		return true // уже зарегистрирован
	}
	file, ok := blobFiles[name]
	if !ok {
		return false
	}
	src := filepath.Join(blobs.dir, filepath.Base(file))
	data, err := os.ReadFile(src)
	if err != nil {
		return false
	}
	blobs.add(name, data)
	return true
}

// unresolvedBlob проверяет все ссылки на блобы в значении --lua-desync.
// Возвращает первое неразрешимое имя и false, если такие есть.
func unresolvedBlob(val string, blobFiles map[string]string, blobs *blobStore, inlineNames map[string]bool) (string, bool) {
	for _, m := range reChainBlobParams.FindAllStringSubmatch(val, -1) {
		name := strings.Trim(m[1], "\"")
		if !resolveBlob(name, blobFiles, blobs, inlineNames) {
			return name, false
		}
	}
	return "", true
}

// luaMissing: функция определена в непрочитанном lua-файле.
func luaMissing(missingFns []string, fn string) bool {
	for _, f := range missingFns {
		if f == fn {
			return true
		}
	}
	return false
}

func splitArg2(tok string) (name, val string) {
	tok = strings.TrimPrefix(tok, "--")
	if i := strings.Index(tok, "="); i >= 0 {
		return tok[:i], tok[i+1:]
	}
	return tok, ""
}

func describeProfileV2(p *flowseal.ProfileV2) string {
	name := p.Name
	if name == "" {
		name = "(без имени)"
	}
	var parts []string
	parts = append(parts, name)
	if len(p.FilterTCP) > 0 {
		parts = append(parts, "tcp="+strings.Join(p.FilterTCP, ","))
	}
	if len(p.FilterUDP) > 0 {
		parts = append(parts, "udp="+strings.Join(p.FilterUDP, ","))
	}
	if len(p.FilterL7) > 0 {
		parts = append(parts, "l7="+strings.Join(p.FilterL7, ","))
	}
	var fns []string
	for _, tok := range p.Chain {
		if n, v := splitArg2(tok); n == "lua-desync" {
			fn, _, _ := strings.Cut(v, ":")
			fns = append(fns, fn)
		}
	}
	if len(fns) > 0 {
		parts = append(parts, strings.Join(fns, "+"))
	}
	if p.GamePorts {
		parts = append(parts, "gamefilter")
	}
	return strings.Join(parts, " ")
}
