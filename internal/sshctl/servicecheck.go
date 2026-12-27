package sshctl

import (
	"regexp"
	"strconv"
	"strings"
)

// ECHPublicName - внешнее имя сервера в ClientHello с ECH (шифрованным именем сервера)
// у Cloudflare: под ним клиент Discord обращается к cdn.discordapp.com и
// media.discordapp.net. Для nfqws2 это имя видно, внутреннее - нет.
const ECHPublicName = "cloudflare-ech.com"

// ECHExcludedWarning - предупреждение, если ECHPublicName записан в exclude.list роутера.
// Пакет ставит профиль исключений раньше остальных и без обхода: соединения с ECH идут
// как есть и режутся, пока обычные запросы к тем же адресам проходят - Discord Desktop
// перестаёт загружать медиа (аватары, вложения, превью), хотя сайт и API работают.
const ECHExcludedWarning = "В exclude.list роутера есть " + ECHPublicName + " - из-за него Discord не загружает медиа (аватары, вложения, превью): " +
	"клиент обращается к CDN с шифрованным именем сервера, а исключённые домены идут без обхода. Уберите эту строку из списка исключений"

// Service - базовый сервис и домены, без которых он не работает на роутере.
type Service struct {
	Name    string
	Domains []string
}

// BaseServices - что проверяется при подключении к роутеру. Это не весь перечень доменов
// сервисов, а база, которая есть в штатном user.list каждой версии nfqws2-keenetic:
// под этими записями клиент обращается к сайту, API, медиа и голосу Discord и к сайту,
// видео и картинкам YouTube. В списках Flowseal доменов YouTube нет - они зашиты
// в профиль стратегии, поэтому при проверке домены профилей конфига, перехватывающих
// 443 порт, считаются так же, как записи user.list.
var BaseServices = []Service{
	{Name: "Discord", Domains: []string{"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media", ECHPublicName}},
	{Name: "YouTube", Domains: []string{"youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com", "googleusercontent.com"}},
}

// ServiceLists - списки роутера, по которым идёт проверка (содержимое файлов), и его
// конфиг: профили стратегии (NFQWS_ARGS_CUSTOM) стоят раньше прочих и перехватывают
// свои домены сами, без user.list. Adding - строки, которыми установка дополнит
// user.list: домен из них считается уже присутствующим. Перед установкой Conf
// заменяют новым конфигом.
type ServiceLists struct {
	User, Auto, Exclude string
	Conf                string
	Adding              []string
}

// serviceListsCmd читает три списка и конфиг одним обращением; пропавшего файла не
// бояться (вывод пустой, код возврата гасится). Маркеры между файлами - строки,
// которых в списках быть не может.
const serviceListsCmd = "cd " + ListsDir + " && for f in user auto exclude; do echo \"@@f2n:$f@@\"; cat $f.list 2>/dev/null; done; " +
	"echo \"@@f2n:conf@@\"; cat " + ConfPath + " 2>/dev/null; true"

// ReadServiceLists читает user.list, auto.list, exclude.list роутера и его конфиг.
func (c *Client) ReadServiceLists() (ServiceLists, error) {
	out, err := c.Run(serviceListsCmd)
	if err != nil {
		return ServiceLists{}, err
	}
	return parseServiceLists(out), nil
}

// parseServiceLists разбирает вывод serviceListsCmd: маркер открывает свой файл,
// всё до первого маркера игнорируется.
func parseServiceLists(out string) ServiceLists {
	var l ServiceLists
	var cur *string // до первого маркера - чужой вывод (баннер сеанса, stderr), не список
	for _, ln := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		switch strings.TrimSpace(ln) {
		case "@@f2n:user@@":
			cur = &l.User
			continue
		case "@@f2n:auto@@":
			cur = &l.Auto
			continue
		case "@@f2n:exclude@@":
			cur = &l.Exclude
			continue
		case "@@f2n:conf@@":
			cur = &l.Conf
			continue
		}
		if cur != nil {
			*cur += strings.TrimSuffix(ln, "\r") + "\n"
		}
	}
	return l
}

// customRe вырезает NFQWS_ARGS_CUSTOM из конфига: переменная начинается с начала
// строки, значение в кавычках может занимать несколько строк.
var customRe = regexp.MustCompile(`(?m)^NFQWS_ARGS_CUSTOM="([^"]*)"`)

// ConfHostDomains - домены профилей стратегии из конфига (NFQWS_ARGS_CUSTOM,
// --hostlist-domains=...) в виде списка, по домену в строке. Учитываются только
// профили, которые перехватывают TCP 443: профиль с другим портом (голосовые сервера
// Discord идут на 2053, 2083, 2087, 2096, 8443) домен на 443 не закрывает.
func ConfHostDomains(conf string) string {
	var custom string
	if m := customRe.FindStringSubmatch(conf); m != nil {
		custom = m[1]
	}
	var b strings.Builder
	tcp443, tcpSet, udp := true, false, false // без фильтра портов профиль берёт все TCP
	var hosts []string
	write := func() {
		if tcp443 && (!udp || tcpSet) {
			for _, h := range hosts {
				for _, d := range strings.Split(h, ",") {
					if d = strings.Trim(d, ` "'`); d != "" {
						b.WriteString(d)
						b.WriteByte('\n')
					}
				}
			}
		}
	}
	for _, tok := range shellFields(custom) {
		switch {
		case tok == "--new":
			write()
			tcp443, tcpSet, udp, hosts = true, false, false, nil
		case strings.HasPrefix(tok, "--filter-tcp="):
			// порты нескольких --filter-tcp одного профиля складываются
			has := portListHas(tok[len("--filter-tcp="):], 443)
			tcp443 = has || tcpSet && tcp443
			tcpSet = true
		case strings.HasPrefix(tok, "--filter-udp="):
			udp = true
		case strings.HasPrefix(tok, "--hostlist-domains="):
			hosts = append(hosts, tok[len("--hostlist-domains="):])
		}
	}
	write()
	return b.String()
}

// shellFields делит текст на слова по пробелам вне кавычек; кавычки снимаются.
func shellFields(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
		case c == '"' || c == '\'':
			quote = c
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return out
}

// portListHas - входит ли порт в список вида 443,80,2053,2083; диапазоны через ":"
// или "-": 19294:19344, 50000-50100.
func portListHas(list string, port int) bool {
	for _, p := range strings.Split(list, ",") {
		lo, hi, ok := strings.Cut(strings.ReplaceAll(p, "-", ":"), ":")
		if !ok {
			hi = lo
		}
		a, errA := strconv.Atoi(strings.TrimSpace(lo))
		b, errB := strconv.Atoi(strings.TrimSpace(hi))
		if errA == nil && errB == nil && a <= port && port <= b {
			return true
		}
	}
	return false
}

// listHasDomain - покрывает ли список домен: записью целиком либо записью родительского
// домена (у nfqws2 запись действует и на поддомены; "^" отменяет). Комментарии не в счёт,
// запись с "!" - локальное исключение.
func listHasDomain(content, domain string) bool {
	domain = strings.ToLower(domain)
	found := false
	for _, ln := range strings.Split(content, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		exact, excl := false, false
		for len(ln) > 0 && (ln[0] == '^' || ln[0] == '!') {
			exact = exact || ln[0] == '^'
			excl = excl || ln[0] == '!'
			ln = ln[1:]
		}
		ln = strings.ToLower(ln)
		hit := ln == domain || (!exact && strings.HasSuffix(domain, "."+ln))
		switch {
		case hit && excl:
			return false
		case hit:
			found = true
		}
	}
	return found
}

// ServiceWarnings - предупреждения по базовым сервисам, по строке на сервис и вид
// проблемы. Пусто - все домены на месте. В исключениях домен выключает обход для
// сервиса - предупреждение выводится всегда, даже если домен записан в user.list
// или в профиль стратегии. Без записи в списках и в профилях стратегии обход по
// имени домена не применяется, пока автохостлист не добавит его сам.
func (l ServiceLists) ServiceWarnings() []string {
	custom := ConfHostDomains(l.Conf)
	var out []string
	for _, s := range BaseServices {
		var excluded, missing []string
		for _, d := range s.Domains {
			if listHasDomain(l.Exclude, d) {
				excluded = append(excluded, d)
				continue
			}
			present := listHasDomain(l.User, d) || listHasDomain(l.Auto, d) || listHasDomain(custom, d)
			for _, a := range l.Adding {
				if present {
					break
				}
				present = listHasDomain(a, d)
			}
			if !present {
				missing = append(missing, d)
			}
		}
		for _, d := range excluded {
			if d == ECHPublicName {
				out = append(out, ECHExcludedWarning)
				continue
			}
			out = append(out, s.Name+": в exclude.list роутера есть "+d+" - с ним "+s.Name+" может не работать. Уберите эту строку из списка исключений")
		}
		if len(missing) > 0 {
			out = append(out, s.Name+": нет ни в user.list, ни в auto.list роутера: "+strings.Join(missing, ", ")+
				" - обход по имени домена к ним не применяется, пока автохостлист не добавит их сам. Добавьте эти домены в user.list")
		}
	}
	return out
}
