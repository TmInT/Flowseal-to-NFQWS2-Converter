package sshctl

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Функции Lua, на которые ссылаются инстансы --lua-desync конфига, должны быть
// определены к моменту старта nfqws2, иначе служба не поднимается. Их дают либо
// lua-файлы, встроенные в сам конфиг (свои скрипты Flowseal), либо библиотеки
// zapret2 на роутере. Второе зависит от версии пакета: например, Flowseal после
// 18.12.2026 ставит в профиль YouTube WS штатный wssize_fixer, появившийся только
// в zapret2 v1.0.9 (nfqws2-keenetic 1.5.4). Проверка идёт до любых изменений на
// роутере, чтобы вместо отката после неудачного рестарта пользователь получил причину.

var (
	reDesyncFn    = regexp.MustCompile(`--lua-desync=([A-Za-z0-9_]+)`)
	reLuaHexBlob  = regexp.MustCompile(`parse_hex\('([0-9a-fA-F]+)'\)`)
	reLuaFunction = regexp.MustCompile(`(?m)^function\s+([A-Za-z0-9_]+)\s*\(`)
)

// LuaFunctionsNeeded — функции Lua, которых конфиг ждёт от библиотек роутера: все
// имена из --lua-desync минус определённые в lua-коде, встроенном в конфиг.
func LuaFunctionsNeeded(conf string) []string {
	embedded := map[string]bool{}
	for _, m := range reLuaHexBlob.FindAllStringSubmatch(conf, -1) {
		b, err := hex.DecodeString(m[1])
		if err != nil {
			continue
		}
		for _, f := range reLuaFunction.FindAllStringSubmatch(string(b), -1) {
			embedded[f[1]] = true
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range reDesyncFn.FindAllStringSubmatch(conf, -1) {
		if n := m[1]; !embedded[n] && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// luaCheckCmd — команда роутера: печатает «MISSING <имя>» для функций из names,
// которых нет среди `function <имя>(` в zapret-lib.lua и zapret-antidpi.lua
// каталога luaDir (файл может лежать как есть или в gzip), и в конце CHECK_DONE.
func luaCheckCmd(luaDir, gzipCmd string, names []string) string {
	libs := make([]string, len(names))
	for i, n := range names {
		libs[i] = "'" + n + "'"
	}
	return "L=$( for f in " + luaDir + "/zapret-lib.lua " + luaDir + "/zapret-antidpi.lua; do " +
		`[ -f "$f" ] && cat "$f"; [ -f "$f.gz" ] && ` + gzipCmd + ` -dc "$f.gz"; done 2>/dev/null ); ` +
		"for n in " + strings.Join(libs, " ") + `; do printf '%s\n' "$L" | grep -q "^function $n(" || echo "MISSING $n"; done; ` +
		"echo CHECK_DONE"
}

const luaCheckDone = "CHECK_DONE"

// luaCheckMissing — разбор ответа команды: отсутствующие функции.
func luaCheckMissing(out string) []string {
	var missing []string
	for _, ln := range strings.Split(out, "\n") {
		if n, ok := strings.CutPrefix(strings.TrimSpace(ln), "MISSING "); ok {
			missing = append(missing, n)
		}
	}
	return missing
}

// luaCheckError — текст ошибки для отсутствующих функций; ver — версия пакета
// nfqws2-keenetic на роутере.
func luaCheckError(missing []string, ver string) error {
	if ver == "" {
		ver = "версия не определена"
	}
	if slices.Contains(missing, "wssize_fixer") {
		return fmt.Errorf("профиль YouTube WS этой Flowseal использует wssize_fixer, а в zapret2 на роутере его нет "+
			"(пакет nfqws2-keenetic %s): нужен пакет 1.5.4 или новее. На роутере ничего не изменено", ver)
	}
	return fmt.Errorf("в стратегии есть функции Lua, которых нет в zapret2 на роутере "+
		"(пакет nfqws2-keenetic %s): %s. Обновите пакет nfqws2-keenetic. На роутере ничего не изменено",
		ver, strings.Join(missing, ", "))
}

// CheckLuaFunctions возвращает ошибку, если на роутере нет функций Lua, нужных
// конфигу (см. LuaFunctionsNeeded). Конфиг без внешних функций проверку проходит
// без обращений к роутеру.
func (c *Client) CheckLuaFunctions(conf string) error {
	need := LuaFunctionsNeeded(conf)
	if len(need) == 0 {
		return nil
	}
	out, err := c.Run(luaCheckCmd("/opt/etc/nfqws2/lua", "/opt/bin/busybox gzip", need))
	if err != nil {
		return fmt.Errorf("не удалось проверить функции Lua на роутере: %w", err)
	}
	if !strings.Contains(out, luaCheckDone) {
		return fmt.Errorf("не удалось проверить функции Lua на роутере: неожиданный ответ: %s", firstLineOf(out))
	}
	missing := luaCheckMissing(out)
	if len(missing) == 0 {
		return nil
	}
	ver, _ := c.Run(`grep -i '^Version' /opt/lib/opkg/info/nfqws2-keenetic.control 2>/dev/null | cut -d' ' -f2`)
	return luaCheckError(missing, strings.TrimSpace(ver))
}

func firstLineOf(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
