package strattest

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseDiagTarget(t *testing.T) {
	cases := []struct {
		in         string
		host, page string
		wantErr    bool
	}{
		{"rutracker.org", "rutracker.org", "", false},
		{"rutracker.org.", "rutracker.org", "", false},
		{"rutracker.org/forum/index.php", "rutracker.org", "https://rutracker.org/forum/index.php", false},
		{"https://example.com/path?x=1", "example.com", "https://example.com/path?x=1", false},
		{"http://example.com:8080/", "example.com", "http://example.com:8080/", false},
		{"1.2.3.4", "1.2.3.4", "", false},
		{"ftp://example.com", "", "", true},
		{"", "", "", true},
		{"localhost", "", "", true}, // без точки и не IP
	}
	for _, c := range cases {
		host, page, err := parseDiagTarget(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("parseDiagTarget(%q): ожидалась ошибка, получено %q/%q", c.in, host, page)
			}
			continue
		}
		if err != nil || host != c.host || page != c.page {
			t.Errorf("parseDiagTarget(%q) = %q, %q, %v; нужно %q, %q", c.in, host, page, err, c.host, c.page)
		}
	}
}

func TestDiagBogusIP(t *testing.T) {
	ok := []string{"8.8.8.8", "1.1.1.1", "77.88.8.8"}
	for _, s := range ok {
		if bogusIP(net.ParseIP(s)) {
			t.Errorf("%s не должен считаться служебным", s)
		}
	}
	bad := []string{"192.168.5.1", "10.0.0.1", "127.0.0.1", "100.64.0.1", "198.18.0.1", "203.0.113.9", "169.254.1.1"}
	for _, s := range bad {
		if !bogusIP(net.ParseIP(s)) {
			t.Errorf("%s должен считаться служебным", s)
		}
	}
}

// Лестница проверяется по ступеням на локальных серверах (без сети).
func TestDiagnoseRun(t *testing.T) {
	// цель: TLS-сервер (TCP и рукопожатие проходят), объём: HTTP-сервер с файлом
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsSrv.Close()
	budget := int64(20000)
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, budget))
	}))
	defer bigSrv.Close()

	tlsPort := tlsSrv.Listener.Addr().(*net.TCPAddr).Port
	r := &fakeRouter{conf: "CONF", lists: map[string]string{}, running: true}
	var journals []*Journal
	o := DiagOptions{
		Target:      "example.org",
		Budget:      budget,
		Timeout:     2 * time.Second,
		Port:        tlsPort,
		ControlHost: "127.0.0.1",
		ControlSNI:  "ctl",
		VolumeURLs:  []string{bigSrv.URL + "/big"},
		Resolve: func(kind, host string) ([]net.IP, error) {
			return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
		},
		OnJournal: func(j *Journal) { journals = append(journals, j) },
		Sleep:     func(time.Duration) {},
	}

	rep := Diagnose(context.Background(), r, o)

	if rep.Fatal != "" {
		t.Fatalf("fatal=%q", rep.Fatal)
	}
	if !rep.Restored {
		t.Errorf("nfqws2 не отмечен как запущенный обратно")
	}
	if r.running != true || len(r.events) != 2 || r.events[0] != "stop" || r.events[1] != "start" {
		t.Errorf("служба должна останавливаться и запускаться обратно: events=%v running=%v", r.events, r.running)
	}
	if len(journals) != 2 || journals[0] == nil || journals[0].Kind != "diag" || journals[1] != nil {
		t.Errorf("journal диагностики: %+v", journals)
	}
	if len(rep.Steps) != 4 {
		t.Fatalf("ступеней: %d, нужно 4 (DNS, TCP, TLS, объём)", len(rep.Steps))
	}
	for _, s := range rep.Steps {
		if s.Base != DiagOK || s.With != DiagOK {
			t.Errorf("ступень %s: base=%q with=%q, нужно OK/OK (detail: %s)", s.Name, s.Base, s.With, s.Detail)
		}
	}
	if !strings.Contains(rep.Verdict, "не заблокирован") {
		t.Errorf("вердикт при всей зелёной лестнице: %q", rep.Verdict)
	}
}

// Служба не запустилась обратно — жирный Fatal, Restored=false.
func TestDiagnoseStartFail(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsSrv.Close()
	port := tlsSrv.Listener.Addr().(*net.TCPAddr).Port
	r := &fakeRouter{conf: "CONF", lists: map[string]string{}, running: true, failStart: true}
	o := DiagOptions{
		Target: "example.org", Timeout: 2 * time.Second, Port: port,
		ControlHost: "127.0.0.1", ControlSNI: "ctl",
		VolumeURLs: []string{"http://127.0.0.1:1/big"},
		Resolve: func(kind, host string) ([]net.IP, error) {
			return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
		},
		Sleep: func(time.Duration) {},
	}

	rep := Diagnose(context.Background(), r, o)

	if rep.Restored {
		t.Errorf("Restored не должен быть true при упавшем старте")
	}
	if !strings.Contains(rep.Fatal, "НЕ ЗАПУСТИЛСЯ ОБРАТНО") {
		t.Errorf("fatal=%q", rep.Fatal)
	}
}

// Отменённый контекст — до остановки службы.
func TestDiagnoseCancelled(t *testing.T) {
	r := &fakeRouter{conf: "CONF", lists: map[string]string{}, running: true}
	cancel := make(chan struct{})
	close(cancel)
	o := DiagOptions{Target: "example.org", Cancel: cancel, Sleep: func(time.Duration) {}}
	rep := Diagnose(context.Background(), r, o)
	if rep.Fatal != "Остановлено" || len(r.events) != 0 {
		t.Errorf("отменённая диагностика: fatal=%q events=%v", rep.Fatal, r.events)
	}
}

// Подмена DNS: системный отдаёт служебный адрес, 8.8.8.8 — настоящий.
func TestDiagDNSHijack(t *testing.T) {
	o := DiagOptions{Resolve: func(kind, host string) ([]net.IP, error) {
		if kind == "system" {
			return []net.IP{net.IPv4(192, 168, 5, 1)}, nil
		}
		return []net.IP{net.IPv4(77, 88, 8, 8)}, nil
	}}
	status, detail, ip := o.checkDNS(context.Background(), "example.org")
	if status != DiagFail || !strings.Contains(detail, "ПОДМЕНА DNS") {
		t.Errorf("status=%q detail=%q", status, detail)
	}
	if ip.String() != "77.88.8.8" {
		t.Errorf("targetIP=%v — должен браться из прямого ответа", ip)
	}
}

// Разные ответы без служебных адресов — расход (возможно CDN), не подмена.
func TestDiagDNSDiverge(t *testing.T) {
	o := DiagOptions{Resolve: func(kind, host string) ([]net.IP, error) {
		if kind == "system" {
			return []net.IP{net.IPv4(151, 101, 1, 1)}, nil
		}
		return []net.IP{net.IPv4(151, 101, 65, 1)}, nil
	}}
	status, detail, _ := o.checkDNS(context.Background(), "example.org")
	if status != DiagWarn || !strings.Contains(detail, "расходятся") {
		t.Errorf("status=%q detail=%q", status, detail)
	}
}

// Цель: TCP-слушатель, который рвёт соединение после первого байта — DPI-сброс.
func TestDiagSNICut(t *testing.T) {
	// контроль — настоящий TLS-сервер
	ctlSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ctlSrv.Close()
	ctlAddr := ctlSrv.Listener.Addr().(*net.TCPAddr)

	// цель — слушатель, который принимает и сбрасывает (RST)
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	go func() {
		for {
			c, err := raw.Accept()
			if err != nil {
				return
			}
			go func() {
				buf := make([]byte, 1)
				_, _ = c.Read(buf)
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetLinger(0) // close → RST, как делает DPI
				}
				_ = c.Close()
			}()
		}
	}()
	rawPort := raw.Addr().(*net.TCPAddr).Port
	targetIP := net.IPv4(127, 0, 0, 1)

	o := DiagOptions{Timeout: 2 * time.Second, ControlHost: "127.0.0.1", Port: rawPort}
	status, detail := o.checkTLS(context.Background(), targetIP, "blocked.example", ctlAddr.IP, ctlAddr.Port)
	if status != DiagFail || !strings.Contains(detail, "сброшено") {
		t.Errorf("SNI-сброс: status=%q detail=%q", status, detail)
	}

	// зависание: слушатель молчит — проверка падает по таймауту
	hang, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hang.Close()
	go func() {
		for {
			c, err := hang.Accept()
			if err != nil {
				return
			}
			go func() { time.Sleep(2 * time.Second); _ = c.Close() }()
		}
	}()
	o.Timeout = 300 * time.Millisecond
	o.Port = hang.Addr().(*net.TCPAddr).Port // цель теперь — молчащий слушатель
	status, detail = o.checkTLS(context.Background(), targetIP, "frozen.example", ctlAddr.IP, ctlAddr.Port)
	if status != DiagFail || !strings.Contains(detail, "зависло") {
		t.Errorf("SNI-зависание: status=%q detail=%q", status, detail)
	}
}

// Объём: источник отдаёт меньше обещанного и замирает (соединение открыто) —
// FAIL с байтами; источник отдал бюджет целиком — OK.
func TestDiagVolumeStall(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "20000")
		w.Write([]byte("hello")) // 5 байт и тишина, соединение держим открытым
		w.(http.Flusher).Flush()
		time.Sleep(2 * time.Second)
	}))
	defer srv.Close()

	o := DiagOptions{Budget: 20000, Timeout: 300 * time.Millisecond, VolumeURLs: []string{srv.URL + "/big"}}
	status, detail := o.volumeCheck(context.Background(), "")
	if status != DiagFail || !strings.Contains(detail, "5 Б") {
		t.Errorf("обрыв: status=%q detail=%q", status, detail)
	}

	// источник отдаёт всё — OK
	full := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, 20000))
	}))
	defer full.Close()
	o.VolumeURLs = []string{full.URL + "/big"}
	if status, detail := o.volumeCheck(context.Background(), ""); status != DiagOK {
		t.Errorf("полная отдача: status=%q detail=%q", status, detail)
	}
}

// Вердикты по комбинациям ступеней.
func TestDiagVerdict(t *testing.T) {
	steps := func(fn func(map[string]*DiagStep)) []DiagStep {
		m := map[string]*DiagStep{
			diagStepDNS: {Name: diagStepDNS, Base: DiagOK, With: DiagOK},
			diagStepTCP: {Name: diagStepTCP, Base: DiagOK, With: DiagOK},
			diagStepTLS: {Name: diagStepTLS, Base: DiagOK, With: DiagOK},
			diagStepVol: {Name: diagStepVol, Base: DiagOK, With: DiagOK},
		}
		fn(m)
		var out []DiagStep
		for _, s := range m {
			out = append(out, *s)
		}
		return out
	}
	cases := []struct {
		name  string
		steps []DiagStep
		want  string
	}{
		{"подмена DNS", steps(func(m map[string]*DiagStep) { m[diagStepDNS].Base = DiagFail }), "подменяет DNS"},
		{"блок по IP", steps(func(m map[string]*DiagStep) {
			m[diagStepTCP].Base = DiagFail
			m[diagStepTCP].Detail = "не отвечает, контрольный 1.1.1.1 доступен — блок по IP/порту"
		}), "по IP-адресу"},
		{"SNI пробит стратегией", steps(func(m map[string]*DiagStep) { m[diagStepTLS].Base = DiagFail; m[diagStepTLS].With = DiagOK }), "пробивает"},
		{"SNI не пробит", steps(func(m map[string]*DiagStep) { m[diagStepTLS].Base = DiagFail; m[diagStepTLS].With = DiagFail }), "НЕ пробивает"},
		{"объём не спасён", steps(func(m map[string]*DiagStep) { m[diagStepVol].Base = DiagFail; m[diagStepVol].With = DiagFail }), "по объёму и со стратегией"},
		{"объём спасён", steps(func(m map[string]*DiagStep) { m[diagStepVol].Base = DiagFail; m[diagStepVol].With = DiagOK }), "его спасает"},
		{"всё открыто", steps(func(m map[string]*DiagStep) {}), "не заблокирован"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := diagVerdict(c.steps, "example.org"); !strings.Contains(got, c.want) {
				t.Errorf("вердикт %q не содержит %q", got, c.want)
			}
		})
	}
}

// Нет доступа к роутеру (неверный пароль SSH): диагностика НЕ начинается —
// ни остановки службы, ни замеров, ни журнала, никаких фальшивых вердиктов.
func TestDiagnoseNoAccess(t *testing.T) {
	r := &fakeRouter{conf: "CONF", lists: map[string]string{}, running: true}
	r.failConf = errTest("SSH-подключение к 192.168.1.1:222: ssh: handshake failed: ssh: unable to authenticate, no supported methods remain")
	var journals []*Journal
	o := DiagOptions{
		Target: "youtube.com", Timeout: 2 * time.Second,
		OnJournal: func(j *Journal) { journals = append(journals, j) },
		Sleep:     func(time.Duration) {},
	}

	rep := Diagnose(context.Background(), r, o)

	if rep.Fatal == "" || !strings.Contains(rep.Fatal, "Нет доступа к роутеру") {
		t.Fatalf("fatal=%q", rep.Fatal)
	}
	if !strings.Contains(rep.Fatal, "логин и пароль") {
		t.Errorf("нет подсказки про пароль: %q", rep.Fatal)
	}
	if rep.Verdict != "" {
		t.Errorf("вердикт без замеров фальшивый: %q", rep.Verdict)
	}
	if len(r.events) != 0 || rep.Restored {
		t.Errorf("роутер не должен трогаться: events=%v restored=%v", r.events, rep.Restored)
	}
	if len(journals) != 0 {
		t.Errorf("журнал не должен создаваться без доступа: %+v", journals)
	}
}

// Остановка не удалась (доступ пропал посреди диагностики): честная ошибка,
// служба осталась работать, вердикта нет.
func TestDiagnoseStopFail(t *testing.T) {
	r := &fakeRouter{conf: "CONF", lists: map[string]string{}, running: true, failStop: true}
	var journals []*Journal
	o := DiagOptions{
		Target: "youtube.com", Timeout: 2 * time.Second,
		ControlHost: "127.0.0.1", VolumeURLs: []string{"http://127.0.0.1:1/big"},
		Resolve: func(kind, host string) ([]net.IP, error) {
			return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
		},
		OnJournal: func(j *Journal) { journals = append(journals, j) },
		Sleep:     func(time.Duration) {},
	}

	rep := Diagnose(context.Background(), r, o)

	if rep.Fatal == "" || !strings.Contains(rep.Fatal, "Не удалось остановить nfqws2") {
		t.Fatalf("fatal=%q", rep.Fatal)
	}
	if !strings.Contains(rep.Fatal, "роутер не менялся") {
		t.Errorf("в fatal должно быть сказано, что роутер не менялся: %q", rep.Fatal)
	}
	if rep.Verdict != "" {
		t.Errorf("вердикт по одной DNS-ступени фальшивый: %q", rep.Verdict)
	}
	if rep.Restored || len(journals) != 0 {
		t.Errorf("journal/restored не должны появляться: restored=%v journals=%+v", rep.Restored, journals)
	}
	if len(r.events) != 1 || r.events[0] != "stop" {
		t.Errorf("события: %v", r.events)
	}
}

// Разбор ответа DoH (Google DNS JSON API).
func TestParseDoHAnswer(t *testing.T) {
	ips, err := parseDoHAnswer(0, []dohAnswer{{Type: 1, Data: "142.251.20.91"}, {Type: 5, Data: "x"}, {Type: 28, Data: "2607:f8b0:4004:c07::71"}})
	if err != nil || len(ips) != 2 || ips[0].String() != "142.251.20.91" {
		t.Errorf("parseDoHAnswer NOERROR: %v, %v", ips, err)
	}
	if _, err := parseDoHAnswer(3, nil); err == nil || !strings.Contains(err.Error(), "NXDOMAIN") {
		t.Errorf("NXDOMAIN не распознан: %v", err)
	}
	if _, err := parseDoHAnswer(2, nil); err == nil {
		t.Errorf("SERVFAIL не должен проходить")
	}
	if _, err := parseDoHAnswer(0, []dohAnswer{{Type: 5, Data: "x"}}); err == nil {
		t.Errorf("ответ без A/AAAA не должен проходить")
	}
}

// Прямой DNS не ответил, системный отдаёт служебный адрес — это подмена,
// а не «невозможно сверить».
func TestDiagDNSDirectFailBogusSystem(t *testing.T) {
	o := DiagOptions{Resolve: func(kind, host string) ([]net.IP, error) {
		if kind == "system" {
			return []net.IP{net.IPv4(192, 168, 5, 1)}, nil
		}
		return nil, errTest("lookup failed")
	}}
	status, detail, _ := o.checkDNS(context.Background(), "example.org")
	if status != DiagFail || !strings.Contains(detail, "служебный") || !strings.Contains(detail, "DoH/DoT") {
		t.Errorf("status=%q detail=%q", status, detail)
	}
}
