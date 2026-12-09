// Диагностика блокировки по шагам: DNS → TCP 443 → TLS (SNI) → объём.
// Лестница выполняется дважды — без обхода (nfqws2 остановлен) и с активной
// стратегией — и завершается вердиктом: что именно режет провайдер и спасёт
// ли стратегия. Все проверки идут с ПК пользователя, конфиг роутера не меняется.
package strattest

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Ступени лестницы.
const (
	diagStepDNS = "DNS"
	diagStepTCP = "TCP 443"
	diagStepTLS = "TLS (SNI)"
	diagStepVol = "Объём"
)

// Статусы ступени (фронтенд красит: OK зелёным, WARN жёлтым, FAIL красным).
const (
	DiagOK   = "OK"
	DiagFail = "FAIL"
	DiagWarn = "WARN"
	DiagSkip = "—"
)

// Контрольные источники для проверки объёма: крупные отдачи с зарубежных сетей.
// Именно ТСПУ-заморозка «старт прошёл, объём режется» на них и проявляется.
var defaultVolumeURLs = []string{
	"https://speed.cloudflare.com/__down?bytes=2000000",
	"https://nbg1-speed.hetzner.com/100MB.bin",
}

const (
	defaultDiagControlHost = "1.1.1.1" // TCP/TLS-контроль: интернет вообще работает
	defaultDiagControlSNI  = "one.one.one.one"
	defaultDiagBudget      = 2_000_000 // байт на проверку объёма
)

type DiagStep struct {
	Name   string `json:"name"`
	Base   string `json:"base"`   // статус без обхода
	With   string `json:"with"`   // статус с активной стратегией
	Detail string `json:"detail"` // пояснение: IP, байты до обрыва, причина
}

type DiagReport struct {
	Target    string     `json:"target"`
	Host      string     `json:"host"`
	Steps     []DiagStep `json:"steps"`
	Verdict   string     `json:"verdict"`
	Fatal     string     `json:"fatal"`
	Restored  bool       `json:"restored"` // nfqws2 запущен обратно
	DurationS int        `json:"durationS"`
}

type DiagOptions struct {
	Target    string        // домен или URL цели
	Budget    int64         // сколько байт качать на ступени объёма (дефолт 2 МБ)
	Timeout   time.Duration // таймаут одного сетевого шага (дефолт 5 с)
	Progress  func(Progress)
	Cancel    <-chan struct{}
	OnJournal func(*Journal)
	Sleep     func(time.Duration)

	// подмена в тестах; пустые поля берут значения по умолчанию
	Resolve     func(kind, host string) ([]net.IP, error) // kind: "system" | "direct"
	VolumeURLs  []string
	ControlHost string // IP контрольного узла TCP/TLS (дефолт 1.1.1.1)
	ControlPort int    // порт контроля (дефолт = Port; тесты слушают свой)
	ControlSNI  string // SNI для TLS-контроля (дефолт one.one.one.one)
	Port        int    // порт цели (дефолт 443; тесты слушают свой)
}

// Diagnose прогоняет лестницу DNS → TCP → TLS → объём без обхода и с активной
// стратегией. Конфиг роутера не меняется — только stop/start службы, поэтому
// journal пишется в усечённом виде (Kind=diag, без конфига и списков).
func Diagnose(ctx context.Context, r Router, o DiagOptions) *DiagReport {
	rep := &DiagReport{Target: o.Target}
	start := time.Now()
	if o.Sleep == nil {
		o.Sleep = time.Sleep
	}
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.Budget <= 0 {
		o.Budget = defaultDiagBudget
	}
	if o.Port <= 0 {
		o.Port = 443
	}
	if o.ControlHost == "" {
		o.ControlHost = defaultDiagControlHost
	}
	if o.ControlSNI == "" {
		o.ControlSNI = defaultDiagControlSNI
	}
	if o.VolumeURLs == nil {
		o.VolumeURLs = defaultVolumeURLs
	}
	cancelled := func() bool {
		select {
		case <-o.Cancel:
			return true
		default:
			return false
		}
	}
	total := 10
	step := 0
	say := func(format string, a ...interface{}) {
		step++
		if o.Progress != nil {
			o.Progress(Progress{Step: step, Total: total, Msg: fmt.Sprintf(format, a...)})
		}
	}
	done := func() { rep.DurationS = int(time.Since(start).Round(time.Second) / time.Second) }

	host, pageURL, err := parseDiagTarget(o.Target)
	if err != nil {
		rep.Fatal = "Цель не распознана: " + err.Error()
		done()
		return rep
	}
	rep.Host = host
	controlIP := net.ParseIP(o.ControlHost)
	controlPort := o.ControlPort
	if controlPort <= 0 {
		controlPort = o.Port
	}

	// доступ к роутеру проверяется ДО любых действий: без него диагностика
	// не начинается вовсе — ни остановки службы, ни замеров, ни журнала
	say("Проверка доступа к роутеру")
	if _, err := r.Conf(); err != nil {
		rep.Fatal = "Нет доступа к роутеру: " + err.Error() + sshHint(err.Error())
		done()
		return rep
	}
	if cancelled() {
		rep.Fatal = "Остановлено"
		done()
		return rep
	}

	// DNS не зависит от обхода — проверяется один раз до остановки службы
	say("Проверка DNS")
	dnsStatus, dnsDetail, targetIP := o.checkDNS(ctx, host)
	if cancelled() {
		rep.Fatal = "Остановлено"
		done()
		return rep
	}
	dnsStep := DiagStep{Name: diagStepDNS, Base: dnsStatus, With: dnsStatus, Detail: dnsDetail}

	// на время базового замера обход выключается целиком — как в тесте стратегий
	say("Остановка nfqws2 (замер без обхода)")
	if err := r.Stop(); err != nil {
		// служба не остановлена — на роутере ничего не менялось, откат не нужен;
		// вердикт по одной DNS-ступени был бы фальшивым, поэтому только ошибка
		rep.Steps = append(rep.Steps, dnsStep)
		rep.Fatal = "Не удалось остановить nfqws2 (" + firstLine(err.Error()) + ") — замер без обхода пропущен, роутер не менялся. " + sshHint(err.Error())
		done()
		return rep
	}
	rep.Steps = append(rep.Steps, dnsStep)
	if o.OnJournal != nil {
		// конфиг не менялся: для восстановления достаточно запустить службу
		o.OnJournal(&Journal{Kind: "diag", Started: start})
	}
	o.Sleep(settle)

	say("Без обхода: TCP, TLS, объём")
	baseTCP, tcpDetail := o.checkTCP(ctx, targetIP, controlIP, controlPort)
	baseTLS, tlsDetail := o.checkTLS(ctx, targetIP, host, controlIP, controlPort)
	baseVol, volDetail := o.volumeCheck(ctx, pageURL)

	say("Запуск nfqws2 обратно")
	if err := r.Start(); err != nil {
		rep.Fatal = "nfqws2 НЕ ЗАПУСТИЛСЯ ОБРАТНО (" + firstLine(err.Error()) + "). Запустите службу: /opt/etc/init.d/S51nfqws2 restart"
		fillDiagSteps(rep, baseTCP, tcpDetail, baseTLS, tlsDetail, baseVol, volDetail, DiagSkip, DiagSkip, DiagSkip, DiagSkip, DiagSkip, DiagSkip)
		done()
		return rep
	}
	rep.Restored = true
	if o.OnJournal != nil {
		o.OnJournal(nil)
	}
	o.Sleep(settle)

	say("С активной стратегией: TCP, TLS, объём")
	withTCP, withTCPDetail := o.checkTCP(ctx, targetIP, controlIP, controlPort)
	withTLS, withTLSDetail := o.checkTLS(ctx, targetIP, host, controlIP, controlPort)
	withVol, withVolDetail := o.volumeCheck(ctx, pageURL)

	fillDiagSteps(rep, baseTCP, tcpDetail, baseTLS, tlsDetail, baseVol, volDetail,
		withTCP, withTCPDetail, withTLS, withTLSDetail, withVol, withVolDetail)
	rep.Verdict = diagVerdict(rep.Steps, host)
	done()
	return rep
}

// fillDiagSteps складывает результаты двух замеров в ступени TCP/TLS/объём
// (DNS-ступень уже в rep.Steps). detail один на ступень: пояснение того замера,
// который хуже; если замеры различаются — через «; ».
func fillDiagSteps(rep *DiagReport, baseTCP, tcpD, baseTLS, tlsD, baseVol, volD,
	withTCP, withTCPD, withTLS, withTLSD, withVol, withVolD string) {
	merge := func(base, baseDetail, with, withDetail string) string {
		if base == with || baseDetail == withDetail {
			return baseDetail
		}
		return baseDetail + "; с стратегией: " + withDetail
	}
	rep.Steps = append(rep.Steps,
		DiagStep{Name: diagStepTCP, Base: baseTCP, With: withTCP, Detail: merge(baseTCP, tcpD, withTCP, withTCPD)},
		DiagStep{Name: diagStepTLS, Base: baseTLS, With: withTLS, Detail: merge(baseTLS, tlsD, withTLS, withTLSD)},
		DiagStep{Name: diagStepVol, Base: baseVol, With: withVol, Detail: merge(baseVol, volD, withVol, withVolD)},
	)
}

// parseDiagTarget отделяет домен от полного URL: «rutracker.org» и
// «https://rutracker.org/forum/» → host=rutracker.org; полный URL возвращается
// как pageURL для проверки объёма на самой цели.
func parseDiagTarget(s string) (host, pageURL string, err error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", errors.New("пустая строка")
	}
	s = strings.TrimSuffix(s, ".")
	if i := strings.Index(s, "://"); i >= 0 {
		scheme := strings.ToLower(s[:i])
		if scheme != "http" && scheme != "https" {
			return "", "", fmt.Errorf("схема %q — нужен http(s)", scheme)
		}
		rest := s[i+3:]
		hostPort := rest
		if j := strings.IndexAny(rest, "/?#"); j >= 0 {
			hostPort = rest[:j]
			pageURL = s
		}
		if h, _, e := net.SplitHostPort(hostPort); e == nil {
			host = h
		} else {
			host = hostPort
		}
	} else {
		host = s
		if j := strings.IndexAny(s, "/?#"); j >= 0 {
			host = s[:j]
			pageURL = "https://" + s
		}
	}
	host = strings.ToLower(host)
	if host == "" {
		return "", "", errors.New("нет домена")
	}
	if net.ParseIP(host) == nil && !strings.Contains(host, ".") {
		return "", "", fmt.Errorf("%q не похож на домен", host)
	}
	return host, pageURL, nil
}

// directResolver — DNS-клиент, ходящий напрямую на 8.8.8.8 в обход системных
// настроек: так видно, что отвечает «настоящий» DNS, а не заглушка провайдера.
func directResolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		d.Timeout = 5 * time.Second
		return d.DialContext(ctx, network, "8.8.8.8:53")
	}}
}

// directResolve — «настоящий» DNS в обход системных настроек: сначала DoH на
// 8.8.8.8 (порт 443), потому что UDP/53 по пути нередко подменяется или глушится
// провайдером; запасной путь — обычный UDP/53 напрямик. Сертификат 8.8.8.8
// проверяется штатно, подменять ответ так же легко, как UDP, нельзя.
func directResolve(ctx context.Context, host string, timeout time.Duration) ([]net.IP, error) {
	if ips, err := dohResolve(ctx, host, timeout); err == nil {
		return ips, nil
	}
	addrs, err := directResolver().LookupIPAddr(ctx, host)
	return ipAddrs(addrs), err
}

const dohURL = "https://8.8.8.8/resolve"

type dohAnswer struct {
	Type int    `json:"type"`
	Data string `json:"data"`
}

type dohResponse struct {
	Status int         `json:"Status"`
	Answer []dohAnswer `json:"Answer"`
}

// parseDoHAnswer разбирает ответ Google DNS JSON API: Status 0 = NOERROR,
// 3 = NXDOMAIN; берутся A (1) и AAAA (28) записи.
func parseDoHAnswer(status int, answers []dohAnswer) ([]net.IP, error) {
	switch {
	case status == 3:
		return nil, errors.New("домен не существует (NXDOMAIN)")
	case status != 0:
		return nil, fmt.Errorf("DNS-статус %d", status)
	}
	var ips []net.IP
	for _, a := range answers {
		if a.Type != 1 && a.Type != 28 {
			continue
		}
		if ip := net.ParseIP(a.Data); ip != nil {
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("нет A/AAAA записей в ответе")
	}
	return ips, nil
}

func dohResolve(ctx context.Context, host string, timeout time.Duration) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		dohURL+"?name="+url.QueryEscape(host)+"&type=A", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var body dohResponse
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	return parseDoHAnswer(body.Status, body.Answer)
}

func (o *DiagOptions) resolve(kind, host string) ([]net.IP, error) {
	if o.Resolve != nil {
		return o.Resolve(kind, host)
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	defer cancel()
	switch kind {
	case "system":
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		return ipAddrs(addrs), err
	default:
		return directResolve(ctx, host, o.Timeout)
	}
}

func ipAddrs(addrs []net.IPAddr) []net.IP {
	var out []net.IP
	for _, a := range addrs {
		out = append(out, a.IP)
	}
	return out
}

// pickIP4 предпочитает IPv4: у части пользователей IPv6-маршрута нет,
// и проверка по v6-адресу дала бы ложный «блок по IP».
func pickIP4(ips []net.IP) net.IP {
	var any net.IP
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			return v4
		}
		if any == nil {
			any = ip
		}
	}
	return any
}

// bogusIP — служебные адреса, которые честный DNS не отдаёт для обычного сайта:
// приватные сети, CGNAT, диапазоны документации, FakeIP (podkop/клиенты).
func bogusIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		for _, cidr := range []string{
			"100.64.0.0/10",                                     // CGNAT
			"198.18.0.0/15",                                     // бенчмарк/FakeIP
			"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", // документация
		} {
			_, network, _ := net.ParseCIDR(cidr)
			if network.Contains(v4) {
				return true
			}
		}
	}
	return false
}

// allBogus — все адреса служебные (честный DNS так не отвечает).
func allBogus(ips []net.IP) bool {
	for _, ip := range ips {
		if !bogusIP(ip) {
			return false
		}
	}
	return true
}

// checkDNS сравнивает системный DNS с прямым запросом на 8.8.8.8 (DoH, запасной
// путь UDP/53). DNS не зависит от nfqws2 — статус попадает в обе колонки.
func (o *DiagOptions) checkDNS(ctx context.Context, host string) (status, detail string, targetIP net.IP) {
	sys, errS := o.resolve("system", host)
	dir, errD := o.resolve("direct", host)
	if errD != nil || len(dir) == 0 {
		// прямой DNS недоступен — сверить не с чем; цели берём из системного
		if errS != nil || len(sys) == 0 {
			return DiagFail, "DNS не отвечает ни системный, ни 8.8.8.8", nil
		}
		targetIP = pickIP4(sys)
		if allBogus(sys) {
			return DiagFail, "системный DNS отдаёт служебный " + ipStr(pickIP4(sys)) + ", а прямой 8.8.8.8 не ответил (" + errText(errD) + ") — проверьте DNS (DoH/DoT на роутере)", targetIP
		}
		return DiagWarn, "8.8.8.8 не ответил (" + errText(errD) + ") — сверка невозможна, цель: " + ipStr(targetIP), targetIP
	}
	targetIP = pickIP4(dir)
	if errS != nil || len(sys) == 0 {
		return DiagFail, "системный DNS не отвечает, 8.8.8.8 отдаёт " + ipStr(targetIP), targetIP
	}
	seen := map[string]bool{}
	for _, ip := range sys {
		seen[ip.String()] = true
	}
	for _, ip := range dir {
		if seen[ip.String()] {
			return DiagOK, "системный DNS и 8.8.8.8 согласны, цель: " + ipStr(targetIP), targetIP
		}
	}
	if targetIP == nil {
		targetIP = pickIP4(sys)
	}
	if allBogus(sys) {
		return DiagFail, "ПОДМЕНА DNS: системный отдаёт служебный " + ipStr(pickIP4(sys)) + ", настоящий (8.8.8.8): " + ipStr(targetIP), targetIP
	}
	return DiagWarn, "ответы расходятся: системный " + ipStr(pickIP4(sys)) + ", 8.8.8.8 " + ipStr(targetIP) + " (возможно, гео/CDN)", targetIP
}

// dialTCP — голое TCP-соединение, без TLS: отвечает ли вообще адрес.
func (o *DiagOptions) dialTCP(ctx context.Context, ip net.IP, port int) error {
	if ip == nil {
		return errors.New("нет IP-адреса цели")
	}
	var d net.Dialer
	d.Timeout = o.Timeout
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		return err
	}
	return conn.Close()
}

// checkTCP: цель против контрольного узла — отличаем блок конкретного адреса
// от «интернета нет вообще».
func (o *DiagOptions) checkTCP(ctx context.Context, targetIP net.IP, controlIP net.IP, controlPort int) (status, detail string) {
	tErr := o.dialTCP(ctx, targetIP, o.Port)
	if tErr == nil {
		return DiagOK, "TCP-соединение установлено (" + ipStr(targetIP) + ":" + strconv.Itoa(o.Port) + ")"
	}
	cErr := o.dialTCP(ctx, controlIP, controlPort)
	if cErr != nil {
		return DiagFail, "TCP недоступен и до цели (" + errText(tErr) + "), и до контрольного " + o.ControlHost + " — проверьте интернет"
	}
	return DiagFail, "TCP " + ipStr(targetIP) + ":" + strconv.Itoa(o.Port) + " не отвечает (" + errText(tErr) + "), контрольный " + o.ControlHost + " доступен — блок по IP/порту"
}

// tlsHandshake — TCP до указанного IP + TLS-рукопожатие с данным SNI
// (сертификат не проверяем: важна доходимость, а не подлинность).
func (o *DiagOptions) tlsHandshake(ctx context.Context, ip net.IP, port int, serverName string) error {
	if ip == nil {
		return errors.New("нет IP-адреса цели")
	}
	var d net.Dialer
	d.Timeout = o.Timeout
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	cfg := &tls.Config{ServerName: serverName, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	hsCtx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	return tls.Client(conn, cfg).HandshakeContext(hsCtx)
}

// checkTLS: если контрольное рукопожатие проходит, а до цели с её именем — нет,
// DPI режет по SNI. Сброс и зависание различаем в пояснении.
func (o *DiagOptions) checkTLS(ctx context.Context, targetIP net.IP, host string, controlIP net.IP, controlPort int) (status, detail string) {
	if err := o.tlsHandshake(ctx, controlIP, controlPort, o.ControlSNI); err != nil {
		return DiagWarn, "TLS не проходит даже до контрольного " + o.ControlHost + " (" + errText(err) + ") — ступень недостоверна"
	}
	err := o.tlsHandshake(ctx, targetIP, o.Port, host)
	if err == nil {
		return DiagOK, "TLS-рукопожатие с " + host + " прошло"
	}
	e := strings.ToLower(err.Error())
	switch {
	// «reset» — Linux-формулировка, «forcibly closed» — Windows (wsarecv, RST)
	case strings.Contains(e, "reset"), strings.Contains(e, "forcibly closed"):
		return DiagFail, "соединение сброшено при TLS-рукопожатии к " + host + " — режется по SNI"
	case strings.Contains(e, "timeout"), strings.Contains(e, "deadline"):
		return DiagFail, "TLS-рукопожатие к " + host + " зависло — тишина в ответ на ClientHello (DPI)"
	default:
		return DiagFail, "TLS-рукопожатие к " + host + " не прошло (" + errText(err) + ")"
	}
}

// volumeProbe качает до budget байт. complete = источник отдал всё (EOF) или
// budget получен; иначе — обрыв посреди потока, count = сколько успело прийти.
func volumeProbe(ctx context.Context, url string, budget int64, timeout time.Duration) (count int64, complete bool, why string) {
	cli := &http.Client{Timeout: timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, false, err.Error()
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, false, errText(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, false, "HTTP " + strconv.Itoa(resp.StatusCode)
	}
	buf := make([]byte, 64*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		count += int64(n)
		if rerr != nil {
			if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
				return count, true, ""
			}
			return count, false, errText(rerr)
		}
		if count >= budget {
			return count, true, ""
		}
	}
}

// volumeCheck — ступень «Объём»: контрольные источники всегда, сама цель —
// если пользователь дал полный URL. Малая страница, дошедшая целиком, — не
// показатель (превью и так ходят), поэтому она не засчитывается как OK,
// а просто не мешает контролю.
func (o *DiagOptions) volumeCheck(ctx context.Context, pageURL string) (status, detail string) {
	if pageURL != "" {
		n, done, why := volumeProbe(ctx, pageURL, o.Budget, o.Timeout*3)
		if n > 0 && !done {
			return DiagFail, "цель оборвалась на " + kb(n) + " (" + why + ")"
		}
	}
	worst, why := int64(0), ""
	for _, u := range o.VolumeURLs {
		if ctx.Err() != nil {
			break
		}
		n, done, w := volumeProbe(ctx, u, o.Budget, o.Timeout*3)
		if done {
			return DiagOK, "контрольный поток загрузился целиком (" + kb(n) + ")"
		}
		if n > worst {
			worst, why = n, w
		}
	}
	if worst == 0 {
		return DiagWarn, "контрольные источники не отдали данных — объём измерить не удалось"
	}
	return DiagFail, "поток оборвался на " + kb(worst) + " из " + kb(o.Budget) + " (" + why + ") — класс ТСПУ «превью есть, видео замирает»"
}

// diagVerdict — вывод одной строкой по лестнице. Порядок правил — снизу вверх:
// сначала то, что стратегией не лечится в принципе (DNS, IP), потом SNI, потом объём.
func diagVerdict(steps []DiagStep, host string) string {
	get := func(name string) DiagStep {
		for _, s := range steps {
			if s.Name == name {
				return s
			}
		}
		return DiagStep{Name: name, Base: DiagSkip, With: DiagSkip}
	}
	dns, tcp, tl, vol := get(diagStepDNS), get(diagStepTCP), get(diagStepTLS), get(diagStepVol)

	switch {
	case dns.Base == DiagFail:
		return "Провайдер подменяет DNS — обход nfqws2 не поможет: настройте DoT/DoH на роутере (см. пояснение ступени DNS)."
	case tcp.Base == DiagFail && strings.Contains(tcp.Detail, "блок по IP"):
		return "Цель блокируется по IP-адресу — стратегии по домену здесь не помогут: нужен туннель/прокси или другой адрес."
	case tcp.Base == DiagFail:
		return "Путь до цели и до контрольного узла не работает — проверьте интернет на роутере."
	case tl.Base == DiagFail && tl.With == DiagOK:
		return "DPI режет по имени сайта (SNI), активная стратегия пробивает — с ней " + host + " должен работать."
	case tl.Base == DiagFail:
		return "DPI режет по SNI и активная стратегия НЕ пробивает — прогоните «Тест стратегий» и поставьте другую."
	case vol.Base == DiagFail && vol.With == DiagFail:
		return "Соединение стартует, но поток режется по объёму и со стратегией (ступень «Объём») — класс «превью есть, видео замирает»: стратегия на поток не действует, подберите другую или увеличьте окно пакета nfqws2."
	case vol.Base == DiagFail:
		return "Без обхода поток режется по объёму, активная стратегия его спасает."
	case dns.Base == DiagWarn:
		return "Явной блокировки не видно; DNS-ответы расходятся (возможно, CDN/гео) — если сайт всё же не открывается, проверьте DNS."
	case tcp.Base == DiagWarn || tl.Base == DiagWarn || vol.Base == DiagWarn:
		return "Явной блокировки не видно, но часть ступеней не достоверна — смотрите пояснения."
	case tcp.Base == DiagOK && tl.Base == DiagOK && vol.Base == DiagOK:
		return "Для вашего провайдера " + host + " не заблокирован — проблема не в обходе (смотрите клиент/приложение)."
	default:
		return "Однозначного вывода нет — смотрите пояснения по ступеням."
	}
}

func ipStr(ip net.IP) string {
	if ip == nil {
		return "?"
	}
	return ip.String()
}

func kb(n int64) string {
	if n < 1024 {
		return strconv.FormatInt(n, 10) + " Б"
	}
	return strconv.FormatInt(n/1024, 10) + " КБ"
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if i := strings.IndexByte(s, ':'); i > 0 && strings.HasPrefix(s, "net") {
		s = s[i+2:] // «dial tcp 1.2.3.4:443: i/o timeout» → короче
	}
	return strings.TrimSpace(s)
}
