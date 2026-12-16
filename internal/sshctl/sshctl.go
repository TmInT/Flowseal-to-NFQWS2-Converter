// Package sshctl управляет nfqws2 на роутере по SSH (Entware/dropbear):
// /opt/etc/init.d/S51nfqws2 {start|stop|restart|reload|status}, чтение/запись файлов.
package sshctl

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	ScriptPath = "/opt/etc/init.d/S51nfqws2"
	ConfPath   = "/opt/etc/nfqws2/nfqws2.conf"
	ListsDir   = "/opt/etc/nfqws2/lists"
	LogPath    = "/opt/var/log/nfqws2.log"

	// CommonScriptPath — в старых версиях nfqws2-keenetic переменные init-скрипта
	// (в том числе MAX_PKT_OUT_TCP) лежали здесь; начиная с 1.5.3 файла нет.
	CommonScriptPath = "/opt/etc/init.d/common"

	// WindowMin/WindowMax — допустимое своё значение окна перехвата: нижняя граница
	// позволяет вернуть штатные 64, верхняя бережёт от опечаток вида 40000.
	WindowMin, WindowMax = 1, 1000

	// windowBak — страховочная копия init-скрипта перед правкой окна (для отката).
	// Не в init.d: файлы S* там Entware запускает при старте системы.
	windowBak = "/opt/etc/nfqws2/S51nfqws2.f2n-prev"
)

// WindowValueCmd — текущее значение окна перехвата (пакетов) или пустая строка,
// если переменной нет ни в одном init-скрипте (другая версия пакета).
// Первый в списке S51nfqws2 — начиная с nfqws2-keenetic 1.5.3 переменная только в нём.
var WindowValueCmd = windowValueCmd(ScriptPath, CommonScriptPath)

// windowValueCmd — чтение значения MAX_PKT_OUT_TCP из двух возможных файлов
// (отсутствующий файл grep молча пропускает): «число» или пусто.
func windowValueCmd(f1, f2 string) string {
	return "grep -h -o 'MAX_PKT_OUT_TCP=[0-9][0-9]*' " + f1 + " " + f2 + " 2>/dev/null | head -n 1 | cut -d= -f2"
}

// windowSetCmd — правка значения в обоих возможных местах переменной. Отсутствующий
// common — норма (sed печатает ошибку и даёт код 1), поэтому код не обрывается,
// а результат проверяется повторным чтением (см. SetWindow).
func windowSetCmd(f1, f2 string, n int) string {
	return "sed -i 's/MAX_PKT_OUT_TCP=[0-9][0-9]*/MAX_PKT_OUT_TCP=" + strconv.Itoa(n) + "/' " + f1 + " " + f2 + " 2>/dev/null; true"
}

// WindowCmd — команда установки окна перехвата n пакетов на роутере.
func WindowCmd(n int) string { return windowSetCmd(ScriptPath, CommonScriptPath, n) }

// ParseWindow переводит значение окна перехвата (из GUI или флага) в число пакетов.
// Пустая строка — окно не менять (0); иначе целое из WindowMin..WindowMax.
func ParseWindow(s string) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < WindowMin || n > WindowMax {
		return 0, fmt.Errorf("окно перехвата: нужно целое число от %d до %d", WindowMin, WindowMax)
	}
	return n, nil
}

// WindowNote — строка журнала установки о результате смены окна перехвата.
func WindowNote(before string, n int, err error) string {
	if err != nil {
		return "Окно перехвата: НЕ изменено — " + err.Error()
	}
	if before == strconv.Itoa(n) {
		return fmt.Sprintf("Окно перехвата: %d пакетов (уже стоит)", n)
	}
	return fmt.Sprintf("Окно перехвата: %s → %d пакетов", before, n)
}

// SetWindow ставит окно перехвата n пакетов в init-скрипте пакета и возвращает
// прежнее значение. Окно — сколько первых исходящих пакетов TCP-соединения уходят
// в nfqws2 (правило connbytes 1:$MAX_PKT_OUT_TCP); из nfqws2.conf его перекрыть
// нельзя. Ничего не меняет, если переменная не найдена; после правки проверяет
// синтаксис скрипта и значение — при расхождении возвращает прежнюю редакцию.
// Службу не перезапускает: новые правила ставятся при рестарте, вызывающий
// делает это сам (одним рестартом вместе с новым конфигом).
func (c *Client) SetWindow(n int) (string, error) {
	if n < WindowMin || n > WindowMax {
		return "", fmt.Errorf("окно перехвата: %d вне диапазона %d–%d", n, WindowMin, WindowMax)
	}
	before, err := c.Run(WindowValueCmd)
	if err != nil {
		return "", fmt.Errorf("чтение окна перехвата: %w", err)
	}
	if before == "" {
		return "", fmt.Errorf("в init-скрипте нет настройки MAX_PKT_OUT_TCP (другая версия пакета nfqws2-keenetic)")
	}
	if _, err := c.Run("cp " + ScriptPath + " " + windowBak + " && { " + WindowCmd(n) + "; }"); err != nil {
		return before, fmt.Errorf("запись окна перехвата: %w", err)
	}
	after, err := c.Run("sh -n " + ScriptPath + " && " + WindowValueCmd)
	if err != nil || after != strconv.Itoa(n) {
		_, _ = c.Run("cp " + windowBak + " " + ScriptPath) // прежняя редакция
		if err != nil {
			return before, fmt.Errorf("init-скрипт не прошёл проверку, возвращена прежняя редакция: %w", err)
		}
		return before, fmt.Errorf("после записи получилось «%s» вместо %d, возвращена прежняя редакция", after, n)
	}
	return before, nil
}

type Options struct {
	Host    string // 192.168.1.1
	Port    int    // 22
	User    string // root
	Pass    string
	Timeout time.Duration
}

type Client struct {
	opts Options
}

func New(opts Options) *Client {
	if opts.Port == 0 {
		opts.Port = 22
	}
	if opts.Timeout == 0 {
		opts.Timeout = 15 * time.Second
	}
	return &Client{opts: opts}
}

func (c *Client) dial() (*ssh.Client, error) {
	cfg := &ssh.ClientConfig{
		User: c.opts.User,
		Auth: []ssh.AuthMethod{ssh.Password(c.opts.Pass)},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			return nil // домашняя сеть: ключи dropbear не проверяем
		},
		Timeout: c.opts.Timeout,
	}
	addr := fmt.Sprintf("%s:%d", c.opts.Host, c.opts.Port)
	return ssh.Dial("tcp", addr, cfg)
}

// Run выполняет команду и возвращает объединённый stdout+stderr.
func (c *Client) Run(cmd string) (string, error) {
	scl, err := c.dial()
	if err != nil {
		return "", fmt.Errorf("SSH-подключение к %s:%d: %w", c.opts.Host, c.opts.Port, err)
	}
	defer scl.Close()
	sess, err := scl.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	var out strings.Builder
	sess.Stdout = &out
	sess.Stderr = &out
	if err := sess.Run(cmd); err != nil {
		return strings.TrimSpace(out.String()), fmt.Errorf("%w (вывод: %s)", err, strings.TrimSpace(out.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

// writeFile пишет файл на роутер через stdin (без sftp).
func (c *Client) WriteFile(path, content string) error {
	scl, err := c.dial()
	if err != nil {
		return err
	}
	defer scl.Close()
	sess, err := scl.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	stdin, err := sess.StdinPipe()
	if err != nil {
		return err
	}
	if err := sess.Start("cat > " + path); err != nil {
		return err
	}
	if _, err := stdin.Write([]byte(content)); err != nil {
		return err
	}
	if err := stdin.Close(); err != nil {
		return err
	}
	return sess.Wait()
}

func (c *Client) ReadFile(path string) (string, error) {
	out, err := c.Run("cat " + path + " 2>/dev/null")
	if err != nil {
		return "", err
	}
	return out, nil
}

// Service выполняет действие скрипта управления: start|stop|restart|reload|status.
func (c *Client) Service(action string) (string, error) {
	switch action {
	case "start", "stop", "restart", "reload", "status":
	default:
		return "", fmt.Errorf("недопустимое действие: %s", action)
	}
	return c.Run(ScriptPath + " " + action)
}

// Status возвращает статус службы + наличие правил nfqws в iptables.
func (c *Client) Status() (string, error) {
	st, err := c.Service("status")
	if err != nil {
		return st, nil // status скрипта может возвращать ненулевой код — это норма
	}
	ipt, _ := c.Run("iptables-save 2>/dev/null | grep -c nfqws")
	out := st + "\nПравил nfqws в iptables: " + ipt
	if w, werr := c.Run(WindowValueCmd); werr == nil && w != "" {
		out += "\nОкно перехвата: " + w + " пакетов"
	}
	return out, nil
}

// LogTail возвращает последние n строк лога автохостлиста.
func (c *Client) LogTail(n int) (string, error) {
	return c.Run(fmt.Sprintf("tail -n %d %s 2>/dev/null || echo '(лог пуст)'", n, LogPath))
}

// ConfReader возвращает функцию чтения списков роутера.
func (c *Client) ListReader() func(name string) (string, error) {
	return func(name string) (string, error) {
		return c.ReadFile(ListsDir + "/" + name)
	}
}

// DeployStep выполняет одну команду деплоя с проверкой.
func (c *Client) DeployStep(desc, cmd string) (string, error) {
	out, err := c.Run(cmd)
	if err != nil {
		return out, fmt.Errorf("%s: %w", desc, err)
	}
	return out, nil
}

// WriteConf записывает конфиг с предварительным бэкапом. Возвращает имя бэкапа.
func (c *Client) WriteConf(conf string) (string, error) {
	stamp := time.Now().Format("20060102-150405")
	bak := ConfPath + ".bak-f2n-" + stamp
	if _, err := c.Run("cp " + ConfPath + " " + bak); err != nil {
		return "", fmt.Errorf("бэкап: %w", err)
	}
	if err := c.WriteFile(ConfPath, conf); err != nil {
		return "", fmt.Errorf("запись конфига: %w", err)
	}
	// верификация
	got, err := c.ReadFile(ConfPath)
	if err != nil {
		return bak, fmt.Errorf("проверка конфига: %w", err)
	}
	if got != strings.TrimRight(conf, "\n") {
		return bak, fmt.Errorf("проверка конфига: содержимое на роутере отличается")
	}
	return bak, nil
}

// MergeList читает список, добавляет недостающие строки и записывает обратно.
func (c *Client) MergeList(name string, additions []string) (int, error) {
	cur, err := c.ReadFile(ListsDir + "/" + name)
	if err != nil {
		cur = "" // списка может не быть
	}
	seen := map[string]bool{}
	var out []string
	for _, ln := range strings.Split(cur, "\n") {
		ln = strings.TrimRight(ln, "\r")
		out = append(out, ln)
		t := strings.ToLower(strings.TrimSpace(ln))
		if t != "" {
			seen[t] = true
		}
	}
	added := 0
	for _, a := range additions {
		a = strings.TrimRight(a, "\r")
		t := strings.ToLower(strings.TrimSpace(a))
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, a)
		added++
	}
	if added == 0 {
		return 0, nil
	}
	if err := c.WriteFile(ListsDir+"/"+name, strings.Join(out, "\n")+"\n"); err != nil {
		return 0, fmt.Errorf("запись %s: %w", name, err)
	}
	return added, nil
}

// WanIfaceCmd — определение WAN-интерфейсов роутера одним вызовом: маршруты
// по умолчанию IPv4 и IPv6 (утилита ip) и запасной «route -n» на случай,
// если ip в Entware нет. grep без совпадений даёт код 1 — это норма («нет маршрута»).
const WanIfaceCmd = "ip route show default 2>/dev/null; ip -6 route show default 2>/dev/null; route -n 2>/dev/null | grep '^0\\.0\\.0\\.0'"

// wanDevRe — допустимое имя сетевого интерфейса (eth3, ppp0, eth2.4, nwg1…):
// ограничение длины — IFNAMSIZ, набор символов — чтобы мусор из вывода
// не попал в конфиг, который разбирается шеллом init-скрипта.
var wanDevRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,15}$`)

// ParseWanIfaces извлекает имена интерфейсов из вывода маршрутов по умолчанию.
// Понимает оба формата: «default via 192.168.1.1 dev eth3» (ip route) и
// «0.0.0.0 … eth3» (route -n). Порядок сохраняется — первый маршрут основной,
// дубликаты (один интерфейс в IPv4 и IPv6) убираются, не более 4 имён.
func ParseWanIfaces(out string) []string {
	seen := map[string]bool{}
	var devs []string
	add := func(tok string) {
		if !wanDevRe.MatchString(tok) || seen[tok] || len(devs) >= 4 {
			return
		}
		seen[tok] = true
		devs = append(devs, tok)
	}
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(ln)
		if len(f) == 0 || (f[0] != "default" && f[0] != "0.0.0.0") {
			continue
		}
		for i := 0; i < len(f)-1; i++ {
			if f[i] == "dev" {
				add(f[i+1])
			}
		}
		if f[0] == "0.0.0.0" {
			add(f[len(f)-1])
		}
	}
	return devs
}

// DetectWanIfaces возвращает WAN-интерфейсы роутера через пробел (маршруты
// по умолчанию, IPv4+IPv6) или пустую строку, если определить не удалось.
func (c *Client) DetectWanIfaces() (string, error) {
	out, err := c.Run(WanIfaceCmd)
	if err != nil {
		return "", err
	}
	return strings.Join(ParseWanIfaces(out), " "), nil
}

// PatchISPInterface заменяет значение ISP_INTERFACE в готовом конфиге.
// Меняется только первая строка ISP_INTERFACE=; false — если строки в конфиге нет.
func PatchISPInterface(conf, val string) (string, bool) {
	lines := strings.Split(conf, "\n")
	for i, ln := range lines {
		if strings.HasPrefix(ln, "ISP_INTERFACE=") {
			lines[i] = "ISP_INTERFACE='" + val + "'"
			return strings.Join(lines, "\n"), true
		}
	}
	return conf, false
}

// ISPInterfaceValue возвращает текущее значение ISP_INTERFACE из конфига
// (без кавычек) или пустую строку, если строки нет.
func ISPInterfaceValue(conf string) string {
	for _, ln := range strings.Split(conf, "\n") {
		if s, ok := strings.CutPrefix(ln, "ISP_INTERFACE="); ok {
			return strings.Trim(s, "'\"")
		}
	}
	return ""
}
