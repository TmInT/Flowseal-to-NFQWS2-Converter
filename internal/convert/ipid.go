package convert

import (
	"fmt"
	"strings"
)

// ip_id на роутере. В стратегиях Flowseal стоит ip_id=zero (в 1.x - --ip-id=zero):
// он рассчитан на Windows, где номер пакета вместо нуля подставляет сама система
// (руководство zapret2, «standard ipid»). На Keenetic ноль остаётся нулём: пакеты,
// которые nfqws2 генерирует с ip_id=zero, уходят в сеть с номером 0. Поэтому для
// роутеров Flowseal советует rnd или seq:ip_id_conn (обсуждение 19421), и zero
// заменяется режимом по умолчанию. Options.IpID выбирает режим: пустая строка -
// умолчание DefaultIpID, AsIsIpID - «как в стратегии», без замены. Режимы - из
// того же раздела руководства; применяются только к инстансам с ip_id=zero.

// DefaultIpID - режим для ip_id=zero, если выбор не задан.
const DefaultIpID = "rnd"

// AsIsIpID - «как в стратегии»: ip_id=zero остаётся как есть.
const AsIsIpID = "zero"

// ipIDModes - значения выбора в порядке селектора GUI; умолчание идёт первым.
var ipIDModes = []struct{ mode, label string }{
	{DefaultIpID, "rnd (случайный)"},
	{"seq:ip_id_conn", "seq:ip_id_conn (по порядку, с памятью по соединению)"},
	{"seq", "seq (по порядку)"},
	{"none", "none (не менять)"},
	{AsIsIpID, "как в стратегии (zero)"},
}

// IpIDModes возвращает допустимые значения выбора ip_id в порядке селектора GUI.
func IpIDModes() []string {
	out := make([]string, len(ipIDModes))
	for i, m := range ipIDModes {
		out[i] = m.mode
	}
	return out
}

// IpIDLabel - подпись режима для REPORT; пустой выбор - подпись умолчания.
func IpIDLabel(mode string) string {
	if mode == "" {
		mode = DefaultIpID
	}
	for _, m := range ipIDModes {
		if m.mode == mode {
			return m.label
		}
	}
	return mode
}

// CheckIpID отвергает значение, которого нет среди режимов: неизвестный режим
// не должен попадать в конфиг молча. Пустое - умолчание.
func CheckIpID(mode string) error {
	if mode == "" {
		return nil
	}
	for _, m := range ipIDModes {
		if m.mode == mode {
			return nil
		}
	}
	return fmt.Errorf("неизвестный режим ip_id: %q (допустимы: %s)", mode, strings.Join(IpIDModes(), ", "))
}

// ipIDReplace - режим, которым заменяется ip_id=zero: пустой выбор даёт умолчание,
// «как в стратегии» - пустую строку (не заменять).
func ipIDReplace(mode string) string {
	switch mode {
	case "":
		return DefaultIpID
	case AsIsIpID:
		return ""
	}
	return mode
}

// ipid - режим замены с применённым умолчанием; "" - не заменять.
func (o Options) ipid() string { return ipIDReplace(o.IpID) }

// noteIpID - заметка о замене: сколько инстансов изменилось или что заменять
// было нечего (в стратегии нет ip_id=zero).
func noteIpID(res *Result, mode string, n int) {
	if mode == "" {
		return
	}
	if n > 0 {
		res.Infos = append(res.Infos, fmt.Sprintf("ip_id=zero заменён на ip_id=%s (инстансов: %d)", mode, n))
		return
	}
	res.Infos = append(res.Infos, "ip_id: выбран режим "+mode+", но в стратегии нет ip_id=zero - заменять нечего, конфиг не изменился")
}

// splitLuaArgs делит аргументы --lua-desync по «:» так же, как parse_lua_call
// в nfq2/nfqws.c: «\:» - двоеточие внутри значения, а не разделитель.
func splitLuaArgs(val string) []string {
	var out []string
	start := 0
	for i := 0; i < len(val); i++ {
		switch val[i] {
		case '\\':
			if i+1 < len(val) && val[i+1] == ':' {
				i++
			}
		case ':':
			out = append(out, val[start:i])
			start = i + 1
		}
	}
	return append(out, val[start:])
}

// rewriteIpID заменяет в аргументах --lua-desync политику ip_id=zero режимом
// mode («seq:ip_id_conn» разворачивается в ip_id=seq и отдельный флаг
// ip_id_conn - так эти поля читает apply_ip_id). ip_id_conn при старой политике
// относится к ней и убирается вместе с zero. Второй результат - была ли замена.
func rewriteIpID(val, mode string) (string, bool) {
	parts := splitLuaArgs(val)
	var out []string
	changed := false
	for i := 0; i < len(parts); i++ {
		if parts[i] == "ip_id=zero" {
			changed = true
			if i+1 < len(parts) && parts[i+1] == "ip_id_conn" {
				i++
			}
			out = append(out, splitLuaArgs("ip_id="+mode)...)
			continue
		}
		out = append(out, parts[i])
	}
	if !changed {
		return val, false
	}
	return strings.Join(out, ":"), true
}
