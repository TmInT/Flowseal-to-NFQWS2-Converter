// f2n — Flowseal (zapret-discord-youtube) → NFQWS2-keenetic converter.
//
// Конвертирует .bat-профиль Flowseal в каноничный nfqws2.conf и умеет
// устанавливать результат на роутер по SSH (Entware):
//
//	бэкап → запись конфига (блобы inline) → слияние списков → restart → status.
package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"f2n/internal/convert"
	"f2n/internal/sshctl"
)

const usage = `f2n — конвертер профилей Flowseal (zapret-discord-youtube) в конфиг nfqws2-keenetic

Использование:
  f2n <папка-flowseal> <профиль.bat> [флаги]            конвертация
  f2n <папка-flowseal> <профиль.bat> -ssh-deploy        конвертация + установка по SSH
  f2n -ssh-status                                        статус службы на роутере
  f2n -ssh-restart                                       перезапуск службы
  f2n -ssh-log                                           хвост лога автохостлиста

Флаги:
  -o путь        каталог результата (по умолчанию ./converted)
  -iface имя     WAN-интерфейс роутера (по умолчанию eth3; при деплое определяется автоматически)
  -policy имя    имя политики Keenetic (по умолчанию nfqws)
  -gf режим      Game Filter: disabled|tcp|udp|all (по умолчанию disabled)
  -zapret N      версия Zapret в папке: 1 (winws.exe) | 2 (winws2.exe); по умолчанию определяется по батнику
  -ytws режим    YouTube WS (Zapret 2.0): disabled|ws-fake|ws-disorder|ws-disorder2 (по умолчанию ws-disorder,
                 как в Flowseal: надёжнее для загрузки видео, но медленнее; -ytws disabled — полная скорость,
                 если провайдер и так не замедляет YouTube)
  -ytws-exact    wssize-профиль с параметрами Flowseal дословно (wsize=1:scale=1) вместо scale=6. Требует
                 выключенного ускорителя роутера (Keenetic: no ppe) и полного перехвата ACK, иначе googlevideo ~45 КБ/с
  -ip-id режим   ip_id вместо ip_id=zero из стратегии (Zapret 1.x и 2.0, включая профиль YouTube WS):
                 rnd | seq:ip_id_conn | seq | none | zero. По умолчанию rnd; zero - «как в стратегии».
                 zero рассчитан на Windows; на роутере пакеты с ним уходят с номером 0, поэтому
                 Flowseal советует rnd или seq:ip_id_conn
  -strict        считать любое предупреждение ошибкой
  -dry-run       только показать конфиг, ничего не писать

SSH (Entware, порт 222):
  -ssh-host IP   адрес роутера (по умолчанию 192.168.1.1)
  -ssh-port N    порт SSH (по умолчанию 222; также переменная F2N_SSH_PORT)
  -ssh-user      пользователь (по умолчанию root)
  -ssh-pass      пароль (иначе будет запрошен)
  -ssh-status    статус службы (S51nfqws2 status + iptables)
  -ssh-restart   перезапуск службы
  -ssh-log       последние 50 строк лога автохостлиста
  -ssh-deploy    установить: бэкап → конфиг → списки → restart → status
  -ssh-window N  окно перехвата пакетов (штатно 64; типовые 120–400, допустимо 1–1000). С -ssh-deploy
                 применяется перед restart; само по себе — ставит окно и перезапускает службу
  -deploy-check  проверить SSH-доступ и запись, ничего не меняя
`

func main() {
	var pos []string
	out, iface, policy, gf := "converted", "eth3", "nfqws", "disabled"
	sourceVer, ytws := "", ""
	ipID := convert.DefaultIpID
	strict, dryRun, sshDeploy, checkOnly, ytwsExact := false, false, false, false, false
	sshMode := ""
	sshHost, sshUser, sshPass := "192.168.1.1", "root", ""
	sshPort, sshPortFlag := 222, ""
	sshWindowFlag := ""

	boolFlags := map[string]*bool{
		"-strict": &strict, "-dry-run": &dryRun, "-ytws-exact": &ytwsExact,
		"-ssh-status": new(bool), "-ssh-restart": new(bool), "-ssh-log": new(bool),
		"-ssh-deploy": &sshDeploy, "-deploy-check": &checkOnly, "-deploy": &sshDeploy,
	}
	valFlags := map[string]*string{
		"-o": &out, "-iface": &iface, "-policy": &policy, "-gf": &gf,
		"-zapret": &sourceVer, "-ytws": &ytws, "-ip-id": &ipID,
		"-ssh-host": &sshHost, "-ssh-user": &sshUser, "-ssh-pass": &sshPass,
		"-ssh-mode": &sshMode, "-ssh-port": &sshPortFlag, "-ssh-window": &sshWindowFlag,
	}

	argv := os.Args[1:]
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if b, ok := boolFlags[a]; ok {
			*b = true
			if a == "-ssh-status" {
				sshMode = "status"
			} else if a == "-ssh-restart" {
				sshMode = "restart"
			} else if a == "-ssh-log" {
				sshMode = "log"
			}
			continue
		}
		if p, ok := valFlags[a]; ok {
			if i+1 >= len(argv) {
				fmt.Fprintf(os.Stderr, "f2n: флаг %s требует значение\n", a)
				os.Exit(2)
			}
			*p = argv[i+1]
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			fmt.Fprintf(os.Stderr, "f2n: неизвестный флаг %s\n", a)
			os.Exit(2)
		}
		pos = append(pos, a)
	}
	if strings.HasPrefix(sshMode, "-") || sshMode == "" && checkOnly {
		// sanity
	}
	gf = strings.ToLower(gf)
	switch gf {
	case "disabled", "tcp", "udp", "all":
	default:
		fmt.Fprintf(os.Stderr, "f2n: -gf должен быть disabled|tcp|udp|all\n")
		os.Exit(2)
	}
	switch sourceVer {
	case "", "1", "2":
	default:
		fmt.Fprintf(os.Stderr, "f2n: -zapret должен быть 1 или 2\n")
		os.Exit(2)
	}
	switch strings.ToLower(ytws) {
	case "", "disabled", "ws-fake", "ws-disorder", "ws-disorder2":
	default:
		fmt.Fprintf(os.Stderr, "f2n: -ytws должен быть disabled|ws-fake|ws-disorder|ws-disorder2\n")
		os.Exit(2)
	}
	ytws = strings.ToLower(ytws)
	// ip_id вместо zero из стратегии: проверяется здесь, а не в конвертере, чтобы
	// ошибка значения звучала как у остальных флагов
	ipID = strings.ToLower(strings.TrimSpace(ipID))
	if err := convert.CheckIpID(ipID); err != nil {
		fmt.Fprintf(os.Stderr, "f2n: -ip-id: %v\n", err)
		os.Exit(2)
	}
	// -ssh-port раньше был описан в usage, но не разбирался (значение попадало в позиционные
	// аргументы и ломало запуск) — теперь это обычный флаг со значением
	if sshPortFlag != "" {
		p, err := strconv.Atoi(sshPortFlag)
		if err != nil || p < 1 || p > 65535 {
			fmt.Fprintf(os.Stderr, "f2n: -ssh-port должен быть числом 1-65535\n")
			os.Exit(2)
		}
		sshPort = p
	}
	if ytwsExact && ytws == "" {
		ytws = "ws-disorder" // дословный режим имеет смысл только вместе с режимом WS
	}
	if ytwsExact && ytws == "disabled" {
		fmt.Fprintf(os.Stderr, "f2n: -ytws-exact используется вместе с -ytws <режим>, а не disabled\n")
		os.Exit(2)
	}
	if p, err := strconv.Atoi(os.Getenv("F2N_SSH_PORT")); err == nil && p > 0 {
		sshPort = p
	}
	window, werr := sshctl.ParseWindow(sshWindowFlag)
	if werr != nil {
		fmt.Fprintf(os.Stderr, "f2n: %v\n", werr)
		os.Exit(2)
	}

	sc := sshctl.New(sshctl.Options{Host: sshHost, Port: sshPort, User: sshUser, Pass: sshPass})

	// --- чисто SSH-режимы (конвертация не нужна) ---
	switch sshMode {
	case "status", "restart", "log":
		if sshPass == "" {
			sshPass = promptPass()
		}
		sc2 := sshctl.New(sshctl.Options{Host: sshHost, Port: sshPort, User: sshUser, Pass: sshPass})
		switch sshMode {
		case "status":
			out, err := sc2.Status()
			fmt.Println(out)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		case "restart":
			out, err := sc2.Service("restart")
			fmt.Println(out)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			time.Sleep(3 * time.Second)
			st, _ := sc2.Service("status")
			fmt.Println(st)
		case "log":
			out, err := sc2.LogTail(50)
			fmt.Println(out)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
		return
	}

	// смена одного окна перехвата — без конвертации (стратегию можно не указывать)
	if window > 0 && len(pos) < 2 {
		if sshPass == "" {
			sshPass = promptPass()
		}
		sc2 := sshctl.New(sshctl.Options{Host: sshHost, Port: sshPort, User: sshUser, Pass: sshPass})
		before, err := sc2.SetWindow(window)
		if err != nil {
			fmt.Fprintf(os.Stderr, "f2n: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(sshctl.WindowNote(before, window, nil))
		out, err := sc2.Service("restart")
		fmt.Println("Restart: " + firstLine(out))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		time.Sleep(3 * time.Second)
		st, _ := sc2.Service("status")
		fmt.Println("Статус: " + firstLine(st))
		return
	}

	if len(pos) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	dir, bat := pos[0], pos[1]

	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		fmt.Fprintf(os.Stderr, "f2n: папка Flowseal не найдена: %s\n", dir)
		os.Exit(2)
	}
	if _, err := os.Stat(bat); err != nil {
		cand := filepath.Join(dir, bat)
		if _, err2 := os.Stat(cand); err2 != nil {
			fmt.Fprintf(os.Stderr, "f2n: батник не найден: %s\n", bat)
			os.Exit(2)
		}
		bat = cand
	}

	if sshDeploy || checkOnly {
		if sshPass == "" {
			sshPass = promptPass()
		}
		sc = sshctl.New(sshctl.Options{Host: sshHost, Port: sshPort, User: sshUser, Pass: sshPass})
		// проверка доступа до конвертации
		if _, err := sc.Run("test -f " + sshctl.ConfPath + " && echo ok"); err != nil {
			fmt.Fprintf(os.Stderr, "f2n: SSH: %v\n", err)
			os.Exit(1)
		}
		// WAN-интерфейс определяется по маршруту по умолчанию роутера: значения
		// вида eth3 по умолчанию может не быть (ppp0, eth2.4, nwg1)
		if wan, err := sc.DetectWanIfaces(); err == nil && wan != "" {
			if wan != iface {
				fmt.Printf("WAN-интерфейс роутера: %s (в флаге -iface %s — используется %s)\n", wan, iface, wan)
				iface = wan
			} else {
				fmt.Println("WAN-интерфейс роутера: " + wan)
			}
		} else {
			fmt.Println("WAN-интерфейс определить не удалось — используется " + iface)
		}
		if w, werr := sc.Run(sshctl.WindowValueCmd); werr == nil && w != "" {
			fmt.Println("Окно перехвата: " + w + " пакетов")
		}
		if checkOnly {
			if sl, serr := sc.ReadServiceLists(); serr == nil {
				for _, w := range sl.ServiceWarnings() {
					fmt.Println("⚠ " + w)
				}
			}
			fmt.Println("SSH: доступ есть, конфиг найден. Полная проверка записи будет выполнена при деплое.")
			return
		}
	}

	opts := convert.Options{
		FlowsealDir:    dir,
		BatFile:        bat,
		OutputDir:      out,
		Interface:      iface,
		Policy:         policy,
		GameFilter:     gf,
		SourceVer:      sourceVer,
		YoutubeWS:      ytws,
		YoutubeWSExact: ytwsExact,
		IpID:           ipID,
		Strict:         strict,
		DryRun:         dryRun,
	}

	res, err := convert.Run(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "f2n: ошибка: %v\n", err)
		os.Exit(1)
	}

	if dryRun {
		fmt.Print(res.Conf)
	} else {
		files, err := convert.WriteOutputs(opts, res)
		if err != nil {
			fmt.Fprintf(os.Stderr, "f2n: ошибка записи: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("Записано:")
		for _, f := range files {
			fmt.Println("  " + f)
		}
	}

	if len(res.SlotTable) > 0 {
		fmt.Println("\nПрофили:")
		for _, l := range res.SlotTable {
			fmt.Println(l)
		}
	}
	if len(res.Infos) > 0 {
		fmt.Println("\nЗаметки:")
		for _, w := range res.Infos {
			fmt.Println("  ℹ " + w)
		}
	}
	if len(res.Warnings) > 0 {
		fmt.Println("\nПредупреждения:")
		for _, w := range res.Warnings {
			fmt.Println("  ⚠ " + w)
		}
	}
	if strict && len(res.Warnings) > 0 {
		fmt.Fprintf(os.Stderr, "\nf2n: strict-режим: предупреждения трактуются как ошибки\n")
		os.Exit(1)
	}

	// --- установка по SSH ---
	if sshDeploy && !dryRun {
		fmt.Printf("\nУстановка на %s (SSH)...\n", sshHost)
		conf := res.Conf
		// функции Lua, которых конфиг ждёт от библиотек роутера: пока ничего не изменено
		if err := sc.CheckLuaFunctions(conf); err != nil {
			fmt.Fprintf(os.Stderr, "f2n: %v\n", err)
			os.Exit(1)
		}
		// базовые домены Discord и YouTube в списках роутера (в исключениях или
		// отсутствующие): предупреждения выводятся в конце установки; в строгом
		// режиме - ошибка, пока на роутере ничего не изменилось. Установка сама
		// дополнит user.list, а профили нового конфига перехватывают свои домены на 443 -
		// те и другие считаются уже добавленными
		adds, _ := convert.ListAdditions(dir)
		var svcWarns []string
		if sl, serr := sc.ReadServiceLists(); serr == nil {
			sl.Adding = adds["user.list"]
			sl.Conf = conf
			svcWarns = sl.ServiceWarnings()
		}
		if len(svcWarns) > 0 && strict {
			fmt.Fprintf(os.Stderr, "f2n: strict-режим: %s (на роутере ничего не изменено)\n", strings.Join(svcWarns, "; "))
			os.Exit(1)
		}
		bak, err := sc.WriteConf(conf)
		if err != nil {
			fmt.Fprintf(os.Stderr, "f2n: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("  ✓ Бэкап: " + bak)

		total := 0
		for _, name := range []string{"user.list", "exclude.list", "ipset.list", "ipset_exclude.list"} {
			n, err := sc.MergeList(name, adds[name])
			if err != nil {
				fmt.Fprintf(os.Stderr, "f2n: списки: %v\n", err)
				os.Exit(1)
			}
			total += n
			fmt.Printf("  ✓ Список %s: +%d строк\n", name, n)
		}
		_ = total

		// окно перехвата — до рестарта: правила connbytes ставятся этим же рестартом;
		// сбой установку стратегии не срывает
		if window > 0 {
			before, serr := sc.SetWindow(window)
			if serr != nil {
				fmt.Fprintf(os.Stderr, "f2n: %v\n", sshctl.WindowNote(before, window, serr))
			} else {
				fmt.Println("  ✓ " + sshctl.WindowNote(before, window, nil))
			}
		}

		out, err := sc.Service("restart")
		fmt.Println("  ✓ Restart: " + firstLine(out))
		if err != nil {
			fmt.Fprintf(os.Stderr, "f2n: restart: %v\n", err)
			fmt.Fprintln(os.Stderr, "  Откат: cp "+bak+" "+sshctl.ConfPath+" и повторный restart")
			os.Exit(1)
		}
		time.Sleep(3 * time.Second)
		st, _ := sc.Service("status")
		fmt.Println("  ✓ Статус: " + firstLine(st))
		ipt, _ := sc.Run("iptables-save 2>/dev/null | grep -c nfqws")
		fmt.Println("  ✓ Правил nfqws в iptables: " + ipt)
		for _, w := range svcWarns {
			fmt.Println("  ⚠ " + w)
		}
		fmt.Println("\nГотово. Проверьте Discord/YouTube с клиента.")
	} else if checkOnly {
		fmt.Println("SSH доступ проверен (см. выше). Конвертация не выполнялась.")
	}
	fmt.Println("\nГотово. Установка — см. REPORT.md в каталоге результата.")
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "\n"); i >= 0 {
		s = s[:i]
	}
	return s
}

func promptPass() string {
	fmt.Print("Пароль SSH роутера: ")
	sc := bufio.NewScanner(os.Stdin)
	sc.Scan()
	return strings.TrimSpace(sc.Text())
}
