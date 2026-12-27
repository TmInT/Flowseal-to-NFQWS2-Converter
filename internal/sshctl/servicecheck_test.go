package sshctl

import (
	"reflect"
	"strings"
	"testing"
)

// testConf - конфиг с заданным NFQWS_ARGS_CUSTOM (в кавычках, как пишет конвертер).
func testConf(custom string) string {
	return "# Converted by F2N\nMODE_LIST=\"--hostlist=/opt/etc/nfqws2/lists/user.list\"\nNFQWS_ARGS_CUSTOM=\"" + custom + "\"\nIPV6_ENABLED=1\n"
}

func TestListHasDomain(t *testing.T) {
	const cdn = "cdn.discordapp.com" // поддомен базовой записи discordapp.com
	cases := []struct {
		name, content, domain string
		want                  bool
	}{
		{"отдельной строкой", "cloudflare-dns.com\ncloudflare-ech.com\ncloudflare.com\n", ECHPublicName, true},
		{"без завершающего перевода строки", "cloudflare-dns.com\ncloudflare-ech.com", ECHPublicName, true},
		{"CRLF и пробелы", "a.com\r\n  cloudflare-ech.com  \r\n", ECHPublicName, true},
		{"без учёта регистра", "Cloudflare-ECH.com\n", ECHPublicName, true},
		{"родительская запись", "discordapp.com\n", cdn, true},
		{"родительская запись с ^ - только сама", "^discordapp.com\n", cdn, false},
		{"комментарий не считается", "# cloudflare-ech.com\n", ECHPublicName, false},
		{"поддомен не покрывает родителя", "x.cloudflare-ech.com\n", ECHPublicName, false},
		{"часть другого имени", "cloudflare-ech.com.evil.net\nnotcloudflare-ech.com\n", ECHPublicName, false},
		{"общий суффикс - не родитель", "ech.com\n", ECHPublicName, false},
		{"локальное исключение !", "discordapp.com\n!cdn.discordapp.com\n", cdn, false},
		{"локальное исключение не действует шире записи", "discordapp.com\n!other.discordapp.com\n", cdn, true},
		{"пустой список", "", ECHPublicName, false},
		{"нет имени", "cloudflare-dns.com\ncloudflareaccess.com\n", ECHPublicName, false},
	}
	for _, c := range cases {
		if got := listHasDomain(c.content, c.domain); got != c.want {
			t.Errorf("%s: listHasDomain(%q, %q) = %v, ожидалось %v", c.name, c.content, c.domain, got, c.want)
		}
	}
}

// База есть в каждом списке - предупреждений нет; иначе по строке на сервис и вид проблемы.
func TestServiceWarnings(t *testing.T) {
	full := "discord.com\ndiscord.gg\ndiscordapp.com\ndiscordapp.net\ndiscord.media\n" + ECHPublicName + "\n" +
		"youtube.com\nyoutu.be\ngooglevideo.com\nytimg.com\nggpht.com\ngoogleusercontent.com\n"
	if got := (ServiceLists{User: full}).ServiceWarnings(); len(got) != 0 {
		t.Errorf("полный user.list: ожидалось без предупреждений, получено %q", got)
	}
	if got := (ServiceLists{Auto: full}).ServiceWarnings(); len(got) != 0 {
		t.Errorf("база только в auto.list: ожидалось без предупреждений, получено %q", got)
	}
	var got []string

	// домен только в исключениях: из user.list его запись убрана
	bad := strings.Replace(full, "ytimg.com\n", "", 1)
	got = (ServiceLists{User: bad, Exclude: "ytimg.com\n"}).ServiceWarnings()
	if len(got) != 1 || !strings.HasPrefix(got[0], "YouTube: в exclude.list роутера есть ytimg.com") {
		t.Errorf("исключённый ytimg.com: получено %q", got)
	}
	// в исключениях и одновременно в user.list - исключение важнее, одной строкой
	got = (ServiceLists{User: full, Exclude: "ytimg.com\n"}).ServiceWarnings()
	if len(got) != 1 || !strings.HasPrefix(got[0], "YouTube: в exclude.list роутера есть ytimg.com") {
		t.Errorf("исключённый ytimg.com при записи в user.list: получено %q", got)
	}
	// ECH в исключениях - отдельный текст
	got = (ServiceLists{User: strings.Replace(full, ECHPublicName+"\n", "", 1), Exclude: ECHPublicName + "\n"}).ServiceWarnings()
	if len(got) != 1 || got[0] != ECHExcludedWarning {
		t.Errorf("исключённый %s: получено %q", ECHPublicName, got)
	}
	// домена нет нигде - одной строкой на сервис, перечислением
	miss := strings.Replace(strings.Replace(full, "discord.media\n", "", 1), "ggpht.com\ngoogleusercontent.com\n", "", 1)
	got = (ServiceLists{User: miss}).ServiceWarnings()
	want := []string{
		"Discord: нет ни в user.list, ни в auto.list роутера: discord.media - обход по имени домена к ним не применяется, пока автохостлист не добавит их сам. Добавьте эти домены в user.list",
		"YouTube: нет ни в user.list, ни в auto.list роутера: ggpht.com, googleusercontent.com - обход по имени домена к ним не применяется, пока автохостлист не добавит их сам. Добавьте эти домены в user.list",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("отсутствующие домены:\n получено %q\n ожидалось %q", got, want)
	}
	// то же с установкой, которая дополнит user.list, - предупреждения нет
	got = (ServiceLists{User: miss, Adding: []string{"discord.media", "ggpht.com\ngoogleusercontent.com"}}).ServiceWarnings()
	if len(got) != 0 {
		t.Errorf("отсутствующие домены при дополнении списков: получено %q", got)
	}
	// домена нет в списках, но его на 443 перехватывает профиль стратегии конфига:
	// youtube.com отсутствует, googlevideo.com закрыт профилем, www.youtube.com его не закрывает
	noYT := strings.Replace(strings.Replace(full, "youtube.com\n", "", 1), "googlevideo.com\n", "", 1)
	conf := testConf("--filter-tcp=443\n            --hostlist-domains=googlevideo.com\n            --new\n" +
		"            --filter-tcp=443\n            --hostlist-domains=www.youtube.com\n")
	got = (ServiceLists{User: noYT, Conf: conf}).ServiceWarnings()
	if len(got) != 1 || !strings.HasPrefix(got[0], "YouTube: нет ни в user.list, ни в auto.list роутера: youtube.com - ") {
		t.Errorf("отсутствующий youtube.com при профиле стратегии: получено %q", got)
	}
	// профиль только для голосовых портов домен на 443 не закрывает
	got = (ServiceLists{User: strings.Replace(full, "discord.media\n", "", 1),
		Conf: testConf("--filter-tcp=2053,2083,2087,2096,8443\n--hostlist-domains=discord.media")}).ServiceWarnings()
	if len(got) != 1 || !strings.HasPrefix(got[0], "Discord: нет ни в user.list, ни в auto.list роутера: discord.media - ") {
		t.Errorf("отсутствующий discord.media при профиле без 443: получено %q", got)
	}
	// исключение важнее и записи в user.list, и профиля стратегии
	got = (ServiceLists{User: full, Conf: testConf("--filter-tcp=443\n--hostlist-domains=ytimg.com"), Exclude: "ytimg.com\n"}).ServiceWarnings()
	if len(got) != 1 || !strings.HasPrefix(got[0], "YouTube: в exclude.list роутера есть ytimg.com") {
		t.Errorf("исключённый ytimg.com при профиле стратегии: получено %q", got)
	}
	// запись только поддомена базу не покрывает: www.youtube.com не закрывает прочие
	if got = (ServiceLists{User: strings.Replace(full, "youtube.com\n", "www.youtube.com\n", 1)}).ServiceWarnings(); len(got) != 1 ||
		!strings.Contains(got[0], "YouTube: нет ни в user.list") {
		t.Errorf("только www.youtube.com: получено %q", got)
	}
	// пустые списки - две строки, по сервису
	if got = (ServiceLists{}).ServiceWarnings(); len(got) != 2 {
		t.Errorf("пустые списки: ожидалось 2 предупреждения, получено %q", got)
	}
}

func TestParseServiceLists(t *testing.T) {
	out := "мусор до маркеров\n@@f2n:user@@\na.com\r\n# комментарий\n\n@@f2n:auto@@\nb.com\n@@f2n:exclude@@\nc.com\nd.com\n" +
		"@@f2n:conf@@\r\nNFQWS_ARGS_CUSTOM=\"--filter-tcp=443\n            --hostlist-domains=googlevideo.com\"\r\nIPV6_ENABLED=1"
	l := parseServiceLists(out)
	conf := "NFQWS_ARGS_CUSTOM=\"--filter-tcp=443\n            --hostlist-domains=googlevideo.com\"\nIPV6_ENABLED=1\n"
	if l.User != "a.com\n# комментарий\n\n" || l.Auto != "b.com\n" || l.Exclude != "c.com\nd.com\n" || l.Conf != conf {
		t.Errorf("разбор: user=%q auto=%q exclude=%q conf=%q", l.User, l.Auto, l.Exclude, l.Conf)
	}
	// вывод без маркеров (команда не выполнилась, но вернула текст) - не список
	if l = parseServiceLists("banner\ndiscord.com\n"); l.User != "" || l.Auto != "" || l.Exclude != "" || l.Conf != "" {
		t.Errorf("вывод без маркеров принят за списки: %+v", l)
	}
	// файла нет - маркер есть, содержимого нет
	l = parseServiceLists("@@f2n:user@@\nx.com\n@@f2n:auto@@\n@@f2n:exclude@@\ny.com\n@@f2n:conf@@\n")
	if l.Auto != "" || l.Conf != "" {
		t.Errorf("отсутствующие auto.list и конфиг: %q %q", l.Auto, l.Conf)
	}
	if !strings.Contains(serviceListsCmd, "cat $f.list 2>/dev/null") || !strings.Contains(serviceListsCmd, "cat "+ConfPath+" 2>/dev/null") ||
		!strings.HasSuffix(serviceListsCmd, "; true") {
		t.Errorf("команда чтения списков должна молчать об отсутствии файла и не падать: %s", serviceListsCmd)
	}
}

// Домены профилей берутся из NFQWS_ARGS_CUSTOM конфига (значение - до закрывающей
// кавычки, как его читает shell); профиль без 443 порта не в счёт.
func TestConfHostDomains(t *testing.T) {
	conf := "# NFQWS_ARGS_CUSTOM=\"--hostlist-domains=commented.out\"\n" +
		"NFQWS_ARGS_UDP=\"--filter-udp=19294-19344,50000-50100 --hostlist-domains=udp.only\"\n" +
		"NFQWS_ARGS_CUSTOM=\"--filter-tcp=443\n            --hostlist-domains=googlevideo.com\n" +
		"            --new\n            --filter-tcp=2053,2083,2087,2096,8443\n\t--hostlist-domains='discord.media' --new\n" +
		"            --filter-tcp=80\n            --filter-tcp=400-445\n            --hostlist-domains='yt3.ggpht.com,yt4.ggpht.com'\n" +
		"            --filter-udp=443 --new\n            --filter-udp=443 --hostlist-domains=quic.only --new\n" +
		"            --hostlist-domains=all.ports --new\n            --filter-tcp=80,2053:2096-8443 --hostlist-domains=other.ports\n" +
		"            --hostlist-exclude=/x/exclude.list\"\nLOG_LEVEL=0\n"
	want := "googlevideo.com\nyt3.ggpht.com\nyt4.ggpht.com\nall.ports\n"
	if got := ConfHostDomains(conf); got != want {
		t.Errorf("ConfHostDomains:\n получено  %q\n ожидалось %q", got, want)
	}
	if got := ConfHostDomains("LOG_LEVEL=0\n"); got != "" {
		t.Errorf("конфиг без профилей: %q", got)
	}
}

func TestPortListHas(t *testing.T) {
	cases := []struct {
		list string
		want bool
	}{
		{"443", true}, {"80,443,2053,2083,2087,2096,8443", true}, {"400-445", true}, {"400:445", true},
		{"80,2053,2083,2087,2096,8443", false}, {"19294-19344,50000-50100", false}, {"", false}, {"abc", false},
	}
	for _, c := range cases {
		if got := portListHas(c.list, 443); got != c.want {
			t.Errorf("portListHas(%q, 443) = %v, ожидалось %v", c.list, got, c.want)
		}
	}
}

func TestServiceWarningTexts(t *testing.T) {
	all := append((ServiceLists{}).ServiceWarnings(), ECHExcludedWarning)
	all = append(all, (ServiceLists{Exclude: "ytimg.com\ndiscord.media\n" + ECHPublicName}).ServiceWarnings()...)
	for _, w := range all {
		if strings.ContainsAny(w, "—–") {
			t.Errorf("в предупреждении длинное тире: %s", w)
		}
	}
	for _, want := range []string{ECHPublicName, "exclude.list", "Discord", "Уберите"} {
		if !strings.Contains(ECHExcludedWarning, want) {
			t.Errorf("в предупреждении об ECH нет %q: %s", want, ECHExcludedWarning)
		}
	}
	names := []string{}
	for _, s := range BaseServices {
		names = append(names, s.Name)
	}
	if strings.Join(names, ",") != "Discord,YouTube" {
		t.Errorf("базовые сервисы: %v", names)
	}
}
