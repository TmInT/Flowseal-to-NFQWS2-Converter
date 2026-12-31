// GUI-приложение f2n: обёртка над конвертером и SSH-управлением nfqws2.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"f2n/internal/convert"
	"f2n/internal/flowseal"
	"f2n/internal/sshctl"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// App — публичные методы привязываются к фронтенду (window.go.main.App.*).
type App struct {
	ctx context.Context
}

func NewApp() *App { return &App{} }

func (a *App) startup(ctx context.Context) { a.ctx = ctx }

// ConvertResult — результат конвертации для фронтенда.
type ConvertResult struct {
	Conf      string   `json:"conf"`
	SlotTable []string `json:"slotTable"`
	Warnings  []string `json:"warnings"`
	Infos     []string `json:"infos"`
}

type ConvertOpts struct {
	Dir    string `json:"dir"`
	Bat    string `json:"bat"`
	Iface  string `json:"iface"`
	Policy string `json:"policy"`
	GF     string `json:"gf"`
	Zapret string `json:"zapret"` // "1" | "2" | "" (определить по батнику)
	YTWS   string `json:"ytws"`   // YouTube WS для Zapret 2.0: disabled|ws-fake|ws-disorder|ws-disorder2
	// YTWSExact — wssize-профиль дословно как у Flowseal (wsize=1:scale=1); на роутере
	// требует выключенного ускорителя и полного перехвата ACK. Действует при YTWS != disabled.
	YTWSExact bool `json:"ytwsexact"`
	Strict    bool `json:"strict"`
	// IpID — ip_id вместо ip_id=zero из стратегии: rnd | seq:ip_id_conn | seq | none;
	// zero — «как в стратегии». Пусто — умолчание rnd (convert.DefaultIpID).
	IpID string `json:"ipid"`
}

func (a *App) toOpts(o ConvertOpts, outDir string) convert.Options {
	bat := o.Bat
	if bat != "" {
		if _, err := os.Stat(bat); err != nil {
			// из списка стратегий приходит имя файла — склеиваем с папкой
			bat = filepath.Join(o.Dir, bat)
		}
	}
	iface := strings.TrimSpace(o.Iface)
	if iface == "" {
		// пустое поле «Интерфейс» = авто: на деплое значение подменит
		// определённый по роутеру; здесь же (конвертация/экспорт без SSH)
		// нужен валидный запасной, чтобы конфиг не получил ISP_INTERFACE=''
		iface = "eth3"
	}
	return convert.Options{
		FlowsealDir:    o.Dir,
		BatFile:        bat,
		OutputDir:      outDir,
		Interface:      iface,
		Policy:         o.Policy,
		GameFilter:     strings.ToLower(o.GF),
		SourceVer:      o.Zapret,
		YoutubeWS:      strings.ToLower(o.YTWS),
		YoutubeWSExact: o.YTWSExact && strings.ToLower(o.YTWS) != "disabled",
		IpID:           strings.ToLower(strings.TrimSpace(o.IpID)),
		Strict:         o.Strict,
	}
}

// strictFail — строгий режим: любое предупреждение конвертации считается ошибкой.
func strictFail(strict bool, res *convert.Result) error {
	if strict && len(res.Warnings) > 0 {
		return fmt.Errorf("строгий режим: предупреждений конвертации — %d: %s", len(res.Warnings), strings.Join(res.Warnings, "; "))
	}
	return nil
}

// ListBats возвращает список .bat-профилей в папке Flowseal.
// service*.bat — менеджер службы, в нём стратегий обхода нет (Flowseal в своём
// меню установки исключает его так же).
func (a *App) ListBats(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		name := strings.ToLower(e.Name())
		if !e.IsDir() && strings.HasSuffix(name, ".bat") && !strings.HasPrefix(name, "service") {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// DetectBatVersion определяет версию Zapret у .bat-профиля: 2 (winws2.exe) или 1 (winws.exe).
// Вызывается фронтендом при выборе стратегии, чтобы переключить селектор версии.
func (a *App) DetectBatVersion(dir, bat string) (int, error) {
	p := bat
	if _, err := os.Stat(p); err != nil {
		p = filepath.Join(dir, bat)
	}
	return flowseal.DetectVersion(p)
}

// PickFolder открывает системный диалог выбора папки.
func (a *App) PickFolder() (string, error) {
	return runtime.OpenDirectoryDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Выберите папку zapret-discord-youtube",
	})
}

// Preview конвертирует и возвращает результат без записи на диск.
func (a *App) Preview(o ConvertOpts) (*ConvertResult, error) {
	res, err := convert.Run(a.toOpts(o, "converted"))
	if err != nil {
		return nil, err
	}
	if err := strictFail(o.Strict, res); err != nil {
		return nil, err
	}
	return &ConvertResult{
		Conf:      res.Conf,
		SlotTable: res.SlotTable,
		Warnings:  res.Warnings,
		Infos:     res.Infos,
	}, nil
}

// ExportResult — файлы и каталог экспорта.
type ExportResult struct {
	Files  []string `json:"files"`
	OutDir string   `json:"outDir"`
}

// ExportLocal сохраняет результат конвертации локально (ручная установка).
func (a *App) ExportLocal(o ConvertOpts) (*ExportResult, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	outDir := filepath.Join(filepath.Dir(exe), "converted")
	res, err := convert.Run(a.toOpts(o, outDir))
	if err != nil {
		return nil, err
	}
	if err := strictFail(o.Strict, res); err != nil {
		return nil, err
	}
	files, err := convert.WriteOutputs(a.toOpts(o, outDir), res)
	if err != nil {
		return nil, err
	}
	return &ExportResult{Files: files, OutDir: outDir}, nil
}

// Router — параметры SSH-подключения к роутеру.
type Router struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	User string `json:"user"`
	Pass string `json:"pass"`
}

func (a *App) sshClient(r Router) *sshctl.Client {
	port := r.Port
	if port == 0 {
		port = 222
	}
	return sshctl.New(sshctl.Options{Host: r.Host, Port: port, User: r.User, Pass: r.Pass})
}

// RouterCheck проверяет SSH-доступ и наличие конфига nfqws2, попутно
// показывает WAN-интерфейс роутера (маршрут по умолчанию) и окно перехвата.
func (a *App) RouterCheck(r Router) (string, error) {
	c := a.sshClient(r)
	out, err := c.Run("test -f /opt/etc/nfqws2/nfqws2.conf && echo 'SSH OK, конфиг на месте' && /opt/etc/init.d/S51nfqws2 status")
	if err != nil {
		return out, err
	}
	if wan, err := c.DetectWanIfaces(); err == nil && wan != "" {
		out += "\nWAN-интерфейс (маршрут по умолчанию роутера): " + wan
		if conf, rerr := c.ReadFile(sshctl.ConfPath); rerr == nil {
			out += "\nВ конфиге: ISP_INTERFACE='" + sshctl.ISPInterfaceValue(conf) + "'"
		}
	}
	if w, werr := c.Run(sshctl.WindowValueCmd); werr == nil && w != "" {
		out += "\nОкно перехвата: " + w + " пакетов"
	}
	if sl, serr := c.ReadServiceLists(); serr == nil {
		for _, w := range sl.ServiceWarnings() {
			out += "\n⚠ " + w
		}
	}
	return out, nil
}

// Version возвращает версию инструмента (для футера GUI).
func (a *App) Version() string { return convert.Version() }

// exeDir возвращает каталог, где лежит .exe (туда же пишутся бэкапы и артефакты).
func exeDir() string {
	exe, err := os.Executable()
	if err != nil {
		d, _ := os.Getwd()
		return d
	}
	return filepath.Dir(exe)
}

// DeploySSH конвертирует и устанавливает: бэкап → конфиг → списки → окно перехвата
// (если выбрано) → restart → статус. window — окно перехвата пакетов ("" — не менять).
func (a *App) DeploySSH(o ConvertOpts, r Router, updateLists bool, window string) ([]string, error) {
	w, err := sshctl.ParseWindow(window)
	if err != nil {
		return nil, err // значение проверяется до любых действий с роутером
	}
	outDir := filepath.Join(exeDir(), "last-deploy")
	res, err := convert.Run(a.toOpts(o, outDir))
	if err != nil {
		return nil, err
	}
	// базовые домены Discord и YouTube в списках роутера (в исключениях или отсутствующие).
	// Проверка идёт до записи REPORT.md, чтобы предупреждения попали и туда; в строгом
	// режиме установка останавливается, пока на роутере ничего не изменилось. Строки,
	// которыми установка дополнит user.list, и домены профилей нового конфига на 443 считаются
	// уже присутствующими
	adds, _ := convert.ListAdditions(o.Dir)
	sl, _ := a.sshClient(r).ReadServiceLists()
	if updateLists {
		sl.Adding = adds["user.list"]
	}
	sl.Conf = res.Conf
	svcWarns := sl.ServiceWarnings()
	if len(svcWarns) > 0 {
		if o.Strict {
			return nil, fmt.Errorf("строгий режим: %s (на роутере ничего не изменено)", strings.Join(svcWarns, "; "))
		}
		res.Warnings = append(res.Warnings, svcWarns...)
	}
	if err := strictFail(o.Strict, res); err != nil {
		return nil, err
	}
	if _, err := convert.WriteOutputs(a.toOpts(o, outDir), res); err != nil {
		return nil, err
	}
	c := a.sshClient(r)
	return a.deployKit(c, res.Conf, adds, updateLists, res.Source, w)
}

// DeployFromFolder устанавливает на роутер ранее сохранённую конвертацию
// (папка с nfqws2.conf и, при наличии, lists/*.add) — без повторной конвертации.
// Формат конфига одинаков для конвертаций Zapret 1.x и 2.0; версия источника
// берётся из заголовка и попадает в журнал операций.
func (a *App) DeployFromFolder(r Router, folder string, updateLists bool, window string) ([]string, error) {
	w, err := sshctl.ParseWindow(window)
	if err != nil {
		return nil, err // значение проверяется до любых действий с роутером
	}
	confPath := filepath.Join(folder, "nfqws2.conf")
	conf, err := os.ReadFile(confPath)
	if err != nil {
		return nil, fmt.Errorf("в папке нет nfqws2.conf: %w", err)
	}
	src := "zapret1 (winws.exe)"
	if i := strings.IndexRune(string(conf), '\n'); strings.Contains(string(conf[:max(0, i)]), "(zapret2)") {
		src = "zapret2 (winws2.exe)"
	}
	adds := map[string][]string{}
	if entries, err := os.ReadDir(filepath.Join(folder, "lists")); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".add") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(folder, "lists", e.Name()))
			if err != nil {
				continue
			}
			var lines []string
			for _, ln := range strings.Split(string(data), "\n") {
				ln = strings.TrimSpace(ln)
				if ln != "" {
					lines = append(lines, ln)
				}
			}
			adds[strings.TrimSuffix(e.Name(), ".add")] = lines
		}
	}
	c := a.sshClient(r)
	return a.deployKit(c, string(conf), adds, updateLists, src, w)
}

// emitProgress отправляет прогресс деплоя в фронтенд (Wails-событие).
func (a *App) emitProgress(step, total int, msg string) {
	if a.ctx == nil {
		return
	}
	runtime.EventsEmit(a.ctx, "deploy:progress", map[string]interface{}{
		"step": step, "total": total, "msg": msg,
	})
}

// deployKit: бэкап → конфиг → списки (дополнение с бэкапами) → окно перехвата
// (если выбрано) → restart → статус. src — подпись источника конфига для журнала
// (версия Zapret); window — окно перехвата пакетов (0 — не менять).
func (a *App) deployKit(c *sshctl.Client, conf string, adds map[string][]string, updateLists bool, src string, window int) ([]string, error) {
	// Точный план шагов: источник, интерфейс, бэкап, конфиг, списки (4 шт. либо
	// «не изменялись»), окно перехвата (если выбрано), restart, статус, iptables, готово.
	total := 8
	if updateLists {
		total += 4
	} else {
		total++
	}
	if window > 0 {
		total++
	}
	step := 0
	logs := []string{}
	logf := func(s string) {
		logs = append(logs, s)
		step++
		a.emitProgress(step, total, s)
	}
	// note — внеплановое сообщение (например, откат): в лог, но шаг не увеличивает.
	note := func(s string) {
		logs = append(logs, s)
		a.emitProgress(step, total, s)
	}

	// функции Lua, которых конфиг ждёт от библиотек роутера: проверка, пока на
	// роутере ничего не изменилось (с отсутствующей функцией nfqws2 не стартует)
	if err := c.CheckLuaFunctions(conf); err != nil {
		return nil, err
	}
	// базовые домены Discord и YouTube в списках роутера: предупреждения выводятся
	// в конец журнала, установка не останавливается. Ставится новый конфиг - домены его
	// профилей стратегии на 443 считаются присутствующими
	sl, _ := c.ReadServiceLists()
	if updateLists {
		sl.Adding = adds["user.list"]
	}
	sl.Conf = conf
	svcWarns := sl.ServiceWarnings()

	stamp := time.Now().Format("20060102-150405")
	bak := "/opt/etc/nfqws2/nfqws2.conf.bak-f2n-" + stamp
	curConf, rerr := c.ReadFile("/opt/etc/nfqws2/nfqws2.conf")
	logf("Источник конфигурации: конвертация " + src)
	// WAN-интерфейс определяется по маршрутам по умолчанию роутера: конфиг мог быть
	// собран на другом ПК/роутере, а правила iptables с чужим интерфейсом ставятся
	// мимо трафика — обход выглядит работающим, но молча не действует.
	if wan, derr := c.DetectWanIfaces(); derr == nil && wan != "" {
		if cur := sshctl.ISPInterfaceValue(conf); cur == wan {
			logf("Интерфейс: " + wan + " (маршрут по умолчанию роутера, совпадает с конфигом)")
		} else {
			conf, _ = sshctl.PatchISPInterface(conf, wan)
			if cur == "" {
				cur = "пусто"
			}
			logf("Интерфейс: " + wan + " (маршрут по умолчанию роутера; в конфиге был " + cur + " — заменён)")
		}
	} else {
		logf("Интерфейс: маршрут по умолчанию не определён — оставлен из конфига (" + sshctl.ISPInterfaceValue(conf) + ")")
	}
	if _, err := c.Run("cp /opt/etc/nfqws2/nfqws2.conf " + bak); err != nil {
		return nil, fmt.Errorf("бэкап: %w", err)
	}
	bakDir := filepath.Join(exeDir(), "backups", stamp)
	_ = os.MkdirAll(bakDir, 0o755)
	if rerr == nil {
		_ = os.WriteFile(filepath.Join(bakDir, "nfqws2.conf"), []byte(curConf), 0o644)
	}
	logf("Бэкап конфига: " + bak + " (на роутере) и backups\\" + stamp + "\\nfqws2.conf (на ПК)")

	if err := c.WriteFile("/opt/etc/nfqws2/nfqws2.conf", conf); err != nil {
		return nil, fmt.Errorf("запись конфига: %w", err)
	}
	logf("Конфиг записан и проверен чтением")

	if updateLists {
		for _, name := range []string{"user.list", "exclude.list", "ipset.list", "ipset_exclude.list"} {
			orig, _ := c.ReadFile("/opt/etc/nfqws2/lists/" + name)
			_, _ = c.Run("test -f /opt/etc/nfqws2/lists/" + name + " && cp /opt/etc/nfqws2/lists/" + name + " /opt/etc/nfqws2/lists/" + name + ".bak-f2n-" + stamp)
			if orig != "" {
				_ = os.WriteFile(filepath.Join(bakDir, name), []byte(orig), 0o644)
			}
			n, err := c.MergeList(name, adds[name])
			if err != nil {
				return nil, fmt.Errorf("список %s: %w", name, err)
			}
			logf(fmt.Sprintf("Список %s: +%d строк (дополнение, бэкап сделан)", name, n))
		}
	} else {
		logf("Списки не изменялись (выключено)")
	}

	// Окно перехвата — до рестарта: новые правила connbytes ставятся этим же рестартом.
	// Сбой здесь установку стратегии не срывает — скрипт и конфиг на роутере целы.
	if window > 0 {
		before, werr := c.SetWindow(window)
		logf(sshctl.WindowNote(before, window, werr))
	}

	out, err := c.Run("/opt/etc/init.d/S51nfqws2 restart")
	logf("Restart: " + firstLine(out))
	if err != nil {
		note("ОТКАТ: cp " + bak + " /opt/etc/nfqws2/nfqws2.conf и повторный restart")
		_, _ = c.Run("cp " + bak + " /opt/etc/nfqws2/nfqws2.conf && /opt/etc/init.d/S51nfqws2 restart")
		return logs, fmt.Errorf("restart: %w", err)
	}
	time.Sleep(3 * time.Second)
	st, _ := c.Run("/opt/etc/init.d/S51nfqws2 status")
	ipt, _ := c.Run("iptables-save 2>/dev/null | grep -c nfqws")
	logf("Статус: " + firstLine(st))
	logf("Правил nfqws в iptables: " + firstLine(ipt))
	for _, w := range svcWarns {
		note("⚠ " + w)
	}
	logf("ГОТОВО — проверьте Discord/YouTube с клиента")
	return logs, nil
}

// ServiceAction: start|stop|restart|reload|status.
func (a *App) ServiceAction(r Router, action string) (string, error) {
	return a.sshClient(r).Service(strings.ToLower(action))
}

// RouterLog — последние n строк лога автохостлиста.
func (a *App) RouterLog(r Router, n int) (string, error) {
	return a.sshClient(r).LogTail(n)
}

// validListName — белый список имён списков (защита от путей).
var validListName = map[string]bool{
	"user.list": true, "exclude.list": true, "auto.list": true,
	"ipset.list": true, "ipset_exclude.list": true,
}

// LoadList читает список с роутера для редактора.
func (a *App) LoadList(r Router, name string) (string, error) {
	if !validListName[name] {
		return "", fmt.Errorf("недопустимое имя списка: %s", name)
	}
	out, err := a.sshClient(r).ReadFile("/opt/etc/nfqws2/lists/" + name)
	if err != nil {
		return "", fmt.Errorf("список %s пуст или недоступен", name)
	}
	return out, nil
}

// SaveList сохраняет отредактированный список на роутер (с бэкапом и верификацией).
// Возвращает имя созданного бэкапа.
func (a *App) SaveList(r Router, name, content string) (string, error) {
	if !validListName[name] {
		return "", fmt.Errorf("недопустимое имя списка: %s", name)
	}
	c := a.sshClient(r)
	stamp := time.Now().Format("20060102-150405")
	bak := "/opt/etc/nfqws2/lists/" + name + ".bak-f2n-" + stamp
	if _, err := c.Run("test -f /opt/etc/nfqws2/lists/" + name + " && cp /opt/etc/nfqws2/lists/" + name + " " + bak); err != nil {
		return "", fmt.Errorf("бэкап списка: %w", err)
	}
	if err := c.WriteFile("/opt/etc/nfqws2/lists/"+name, content); err != nil {
		return "", fmt.Errorf("запись списка: %w", err)
	}
	got, err := c.ReadFile("/opt/etc/nfqws2/lists/" + name)
	if err != nil || strings.TrimRight(got, "\r\n") != strings.TrimRight(content, "\r\n") {
		return "", fmt.Errorf("проверка записи не прошла — смотрите бэкап %s", bak)
	}
	return bak, nil
}

// SaveSettings сохраняет настройки интерфейса.
func (a *App) SaveSettings(jsonText string) error {
	dir, err := settingsDir()
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "settings.json"), []byte(jsonText), 0o644)
}

// LoadSettings возвращает сохранённые настройки (или "").
func (a *App) LoadSettings() (string, error) {
	dir, err := settingsDir()
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	if err != nil {
		return "", nil // нет настроек — не ошибка
	}
	return string(data), nil
}

func settingsDir() (string, error) {
	base := os.Getenv("APPDATA")
	if base == "" {
		base = os.Getenv("HOME")
	}
	d := filepath.Join(base, "f2n")
	if err := os.MkdirAll(d, 0o755); err != nil {
		return "", err
	}
	return d, nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "\n"); i >= 0 {
		s = s[:i]
	}
	return s
}
