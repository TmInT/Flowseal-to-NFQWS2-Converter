package convert

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

var confVarRe = regexp.MustCompile(`^([A-Z_0-9]+)="?(.*)$`)

// instancesOf разбирает конфиг на инстансы nfqws2: каждое значение NFQWS_ARGS* - один
// или несколько инстансов, разделённых отдельной строкой --new (NFQWS_BASE_ARGS - общие
// параметры процесса, не инстанс).
func instancesOf(conf string) []string {
	var out, cur []string
	inArgs := false // строки продолжения собираются только у NFQWS_ARGS*
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.Join(cur, " "))
			cur = nil
		}
	}
	for _, line := range strings.Split(conf, "\n") {
		if m := confVarRe.FindStringSubmatch(line); m != nil {
			flush()
			inArgs = strings.HasPrefix(m[1], "NFQWS_ARGS")
			line = m[2]
		}
		if !inArgs {
			continue
		}
		tok := strings.Trim(line, " \t\"")
		if tok == "" {
			continue
		}
		if tok == "--new" {
			flush()
			continue
		}
		cur = append(cur, tok)
	}
	flush()
	return out
}

// without возвращает a без элементов b (с учётом повторов).
func without(a, b []string) []string {
	pool := append([]string(nil), b...)
	var out []string
	for _, s := range a {
		i := indexOf(pool, s)
		if i < 0 {
			out = append(out, s)
			continue
		}
		pool = append(pool[:i], pool[i+1:]...)
	}
	return out
}

func indexOf(list []string, s string) int {
	for i, v := range list {
		if v == s {
			return i
		}
	}
	return -1
}

func hasPortFilter(instance string) bool {
	for _, tok := range strings.Fields(instance) {
		if strings.HasPrefix(tok, "--filter-tcp=") || strings.HasPrefix(tok, "--filter-udp=") {
			return true
		}
	}
	return false
}

// Game Filter на один протокол. В Flowseal переменная второго протокола при этом
// остаётся «12», и его игровой профиль никогда не срабатывает - в конфиге его быть
// не должно. Раньше он попадал туда без фильтра портов, nfqws2 понимала это как
// «все порты», и профиль обрабатывал весь трафик к адресам из ipset-списка
// (TLS Discord обрывался). Все пресеты обеих линий: с включённым фильтром к конфигу
// добавляются только игровые инстансы с фильтром нужного протокола, ничего не пропадает.
func TestGameFilterOneProtocol(t *testing.T) {
	for _, line := range []struct {
		what  string
		names func(t *testing.T) []string
		run   func(t *testing.T, name, gf string) *Result
	}{
		{"1.x", presetNames, runPreset},
		{"2.0", presetNames2, runPreset2},
	} {
		for _, name := range line.names(t) {
			base := instancesOf(line.run(t, name, "disabled").Conf)
			if len(base) == 0 {
				t.Fatalf("%s %s: в конфиге без Game Filter нет инстансов", line.what, name)
			}
			var added [2][]string
			for i, gf := range []string{"tcp", "udp"} {
				res := line.run(t, name, gf)
				cur := instancesOf(res.Conf)
				if lost := without(base, cur); len(lost) > 0 {
					t.Errorf("%s %s, gf=%s: пропали инстансы, которые были без фильтра: %d", line.what, name, gf, len(lost))
				}
				added[i] = without(cur, base)
				want := "--filter-tcp=1024-65535"
				other := "UDP"
				if gf == "udp" {
					want, other = "--filter-udp=1024-65535", "TCP"
				}
				if len(added[i]) == 0 {
					t.Errorf("%s %s, gf=%s: игровые инстансы не добавились", line.what, name, gf)
				}
				for _, inst := range added[i] {
					if !strings.Contains(" "+inst+" ", " "+want+" ") || !hasPortFilter(inst) {
						t.Errorf("%s %s, gf=%s: добавлен инстанс не с фильтром %s: %s", line.what, name, gf, want, inst)
					}
				}
				if !hasPrefixIn(res.Infos, "Game Filter ("+gf+"): игровой профиль "+other+" в конфиг не перенесён") {
					t.Errorf("%s %s, gf=%s: нет заметки о профиле %s: %v", line.what, name, gf, other, res.Infos)
				}
			}
			// «всё» = оба профила сразу
			res := line.run(t, name, "all")
			all := without(instancesOf(res.Conf), base)
			var want []string
			want = append(want, added[0]...)
			want = append(want, added[1]...)
			sort.Strings(all)
			sort.Strings(want)
			if strings.Join(all, "\n") != strings.Join(want, "\n") {
				t.Errorf("%s %s, gf=all: ожидались инстансы режимов tcp и udp вместе (%d), получено %d", line.what, name, len(want), len(all))
			}
			for _, inst := range all {
				if !hasPortFilter(inst) {
					t.Errorf("%s %s, gf=all: инстанс без фильтра портов: %s", line.what, name, inst)
				}
			}
		}
	}
}

// Случай из практики: ALT13 с Game Filter=tcp - добавляется только TCP-профиль
// с --filter-tcp=1024-65535; UDP-профиль (active_game_udp, rndsni) в конфиг не попадает.
func TestGameFilterAlt13Tcp(t *testing.T) {
	base := instancesOf(runPreset(t, "general (ALT13)", "disabled").Conf)
	res := runPreset(t, "general (ALT13)", "tcp")
	added := without(instancesOf(res.Conf), base)
	if len(added) != 1 || !strings.Contains(" "+added[0]+" ", " --filter-tcp=1024-65535 ") {
		t.Fatalf("gf=tcp: ожидался один добавленный инстанс с --filter-tcp=1024-65535, получено %d: %v", len(added), added)
	}
	for _, tok := range []string{"tls_mod=rnd,dupsid", "active_game_udp"} {
		if strings.Contains(added[0], tok) {
			t.Errorf("gf=tcp: в добавленном инстансе есть параметры UDP-профиля (%s)", tok)
		}
	}
	// UDP-профиль появляется только со своим фильтром
	res = runPreset(t, "general (ALT13)", "udp")
	added = without(instancesOf(res.Conf), base)
	if len(added) != 1 || !strings.Contains(" "+added[0]+" ", " --filter-udp=1024-65535 ") || !strings.Contains(added[0], "active_game_udp") {
		t.Fatalf("gf=udp: ожидался один добавленный инстанс UDP с --filter-udp=1024-65535, получено %d: %v", len(added), added)
	}
}
