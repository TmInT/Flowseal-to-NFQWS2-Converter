// Проверка обновлений и самообновление GUI: при запуске сравнивается версия
// с последним релизом GitHub, при наличии новой — фронтенд показывает диалог
// с автоскачиванием (кнопка «Обновить») и переходом на страницу релизов
// («Обновить самому»). Обновляются f2n-gui.exe и, если лежит рядом, f2n.exe.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"f2n/internal/convert"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

const (
	releasesAPI  = "https://api.github.com/repos/TmInT/Flowseal-to-NFQWS2-Converter/releases/latest"
	releasesPage = "https://github.com/TmInT/Flowseal-to-NFQWS2-Converter/releases/latest"
	// минимальный разумный размер gui-бинарника: меньше — битая скачивалка/прокси
	minGUIBytes = 1024 * 1024
)

// API-клиент с таймаутом только для запросов к GitHub API (маленькие ответы).
// Скачивание бинарников идёт отдельным клиентом без общего таймаута.
var gitHubClient = &http.Client{Timeout: 30 * time.Second}

func newGitHubRequest(ctx context.Context, url string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "F2N-updater") // GitHub API требует непустой User-Agent
	req.Header.Set("Accept", "application/vnd.github+json")
	return req, nil
}

// UpdateInfo — результат проверки для фронтенда.
type UpdateInfo struct {
	Available bool   `json:"available"`
	Current   string `json:"current"` // "2.0.3"
	Latest    string `json:"latest"`  // "2.0.4"
	URL       string `json:"url"`
	Note      string `json:"note"` // причина, почему проверки не было (фронтенд молчит)
}

// CheckUpdate сравнивает версию приложения с последним релизом GitHub.
// Вызывается фронтендом при старте; сетевые/лимитные ошибки не ошибка UI —
// просто Available=false. Попутно подчищает остатки прошлых обновлений.
func (a *App) CheckUpdate() UpdateInfo {
	cur := strings.TrimSpace(strings.TrimPrefix(convert.Version(), "F2N v"))
	dir := exeDir()
	cleanupStaleUpdateFiles(dir)
	cleanupOldBackups(dir)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tag, assets, err := fetchLatestRelease(ctx)
	if err != nil {
		return UpdateInfo{Current: cur, URL: releasesPage, Note: err.Error()}
	}
	latest := strings.TrimPrefix(strings.TrimSpace(tag), "v")
	if latest == "" || !newerVersion(latest, cur) {
		return UpdateInfo{Current: cur, Latest: latest, URL: releasesPage}
	}
	return UpdateInfo{Available: true, Current: cur, Latest: latest, URL: releasesPage,
		Note: assetsNote(assets)}
}

func assetsNote(assets map[string]string) string {
	if _, ok := assets["f2n-gui.exe"]; !ok {
		return "в релизе нет f2n-gui.exe"
	}
	return ""
}

// DoUpdate скачивает новый f2n-gui.exe (и f2n.exe, если лежит рядом), подменяет
// файлы, перезапускает приложение и завершает текущий процесс. Прогресс —
// событием "update:progress". Ошибка возвращается фронтенду, перезапуск не делается.
func (a *App) DoUpdate() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	_, assets, err := fetchLatestRelease(ctx)
	cancel()
	if err != nil {
		return fmt.Errorf("релизы недоступны: %w", err)
	}
	guiURL, ok := assets["f2n-gui.exe"]
	if !ok {
		return fmt.Errorf("в релизе нет f2n-gui.exe")
	}
	dir := exeDir()
	emitUpd := func(msg string) {
		if a.ctx != nil {
			runtime.EventsEmit(a.ctx, "update:progress", map[string]interface{}{"msg": msg})
		}
	}

	emitUpd("Скачивание f2n-gui.exe…")
	if err := downloadTo(context.Background(), guiURL, filepath.Join(dir, "f2n-gui.exe.new"), emitUpd); err != nil {
		return err
	}
	if st, err := os.Stat(filepath.Join(dir, "f2n-gui.exe.new")); err != nil {
		return fmt.Errorf("скачанный файл не найден: %w", err)
	} else if st.Size() < minGUIBytes {
		return fmt.Errorf("скачанный файл подозрительно мал (%d КБ) — повреждён прокси/антивирусом", st.Size()/1024)
	}
	withCLI := false
	if _, err := os.Stat(filepath.Join(dir, "f2n.exe")); err == nil {
		if cliURL, ok := assets["f2n.exe"]; ok {
			withCLI = true
			emitUpd("Скачивание f2n.exe…")
			if err := downloadTo(context.Background(), cliURL, filepath.Join(dir, "f2n.exe.new"), emitUpd); err != nil {
				return err
			}
		}
	}

	emitUpd("Замена файлов…")
	notes := applyUpdate(dir, withCLI)
	emitUpd("Перезапуск…")
	exe, err := os.Executable()
	if err != nil {
		exe = filepath.Join(dir, "f2n-gui.exe")
	}
	// дочерний процесс независим: после выхода текущего он продолжает жить.
	// Маркер F2N_CLEAN_OLD=1: когда новая версия стартует и проверит обновления,
	// она удалит откаточные .old — папка не засоряется прежними версиями
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), "F2N_CLEAN_OLD=1")
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("не удалось запустить новую версию: %w", err)
	}
	for _, n := range notes {
		emitUpd(n)
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		os.Exit(0)
	}()
	return nil
}

// applyUpdate подменяет файлы на скачанные .new (вызывается, когда они уже на диске).
// f2n-gui.exe можно переименовать даже запущенным; прежняя версия остаётся как
// f2n-gui.exe.old для ручного отката. Возвращает заметки для пользователя.
func applyUpdate(dir string, withCLI bool) []string {
	var notes []string
	_ = os.Remove(filepath.Join(dir, "f2n-gui.exe.old"))
	if err := os.Rename(filepath.Join(dir, "f2n-gui.exe"), filepath.Join(dir, "f2n-gui.exe.old")); err != nil {
		notes = append(notes, "прежняя версия не переименована: "+err.Error())
	}
	if err := os.Rename(filepath.Join(dir, "f2n-gui.exe.new"), filepath.Join(dir, "f2n-gui.exe")); err != nil {
		notes = append(notes, "НОВАЯ ВЕРСИЯ НЕ УСТАНОВЛЕНА: "+err.Error()+" — она лежит рядом как f2n-gui.exe.new")
	}
	if withCLI {
		if err := os.Remove(filepath.Join(dir, "f2n.exe")); err != nil && !os.IsNotExist(err) {
			notes = append(notes, "f2n.exe не заменён (файл занят) — скачанный лежит рядом как f2n.exe.new")
		} else if err := os.Rename(filepath.Join(dir, "f2n.exe.new"), filepath.Join(dir, "f2n.exe")); err != nil {
			notes = append(notes, "f2n.exe не заменён: "+err.Error())
		}
	}
	return notes
}

// cleanupStaleUpdateFiles удаляет остатки прошлых обновлений и неудачных скачиваний
// (включая оборванные .part). f2n-gui.exe.old (откат последней версии) сохраняется —
// его удаляет cleanupOldBackups после успешного старта новой версии.
func cleanupStaleUpdateFiles(dir string) {
	for _, n := range []string{
		"f2n-gui.exe~", "f2n.exe~", "f2n-gui.exe.new", "f2n.exe.new",
		"f2n-gui.exe.new.part", "f2n.exe.new.part",
	} {
		_ = os.Remove(filepath.Join(dir, n))
	}
}

// cleanupOldBackups удаляет откаточные .old-копии прошлой версии. Вызывается
// только в процессе, который стартовал сразу после успешного обновления:
// старый процесс перед exec помечает его переменной F2N_CLEAN_OLD. Если новая
// версия запустилась — откат больше не нужен, прежние версии всегда можно
// скачать со страницы релизов. Без маркера .old не трогается: он позволяет
// вернуть предыдущую версию простым переименованием.
func cleanupOldBackups(dir string) {
	if os.Getenv("F2N_CLEAN_OLD") != "1" {
		return
	}
	for _, n := range []string{"f2n-gui.exe.old", "f2n.exe.old"} {
		_ = os.Remove(filepath.Join(dir, n))
	}
}

// fetchLatestRelease — tag последнего релиза и его ассеты (имя → URL скачивания).
func fetchLatestRelease(ctx context.Context) (string, map[string]string, error) {
	req, err := newGitHubRequest(ctx, releasesAPI)
	if err != nil {
		return "", nil, err
	}
	resp, err := gitHubClient.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", nil, fmt.Errorf("GitHub API: HTTP %d", resp.StatusCode)
	}
	var body struct {
		TagName string `json:"tag_name"`
		Assets  []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return "", nil, err
	}
	assets := make(map[string]string, len(body.Assets))
	for _, a := range body.Assets {
		assets[a.Name] = a.BrowserDownloadURL
	}
	return body.TagName, assets, nil
}

// newerVersion: latest строго больше current (числовое сравнение сегментов).
func newerVersion(latest, current string) bool {
	l, c := versionParts(latest), versionParts(current)
	if l == nil || c == nil {
		return false
	}
	for i := 0; i < len(l) || i < len(c); i++ {
		var a, b int
		if i < len(l) {
			a = l[i]
		}
		if i < len(c) {
			b = c[i]
		}
		if a != b {
			return a > b
		}
	}
	return false
}

// versionParts разбирает "2.0.10" в [2,0,10]; nil, если версия не разбирается.
func versionParts(v string) []int {
	var out []int
	for _, s := range strings.Split(strings.TrimSpace(v), ".") {
		if s == "" {
			return nil
		}
		n := 0
		for _, r := range s {
			if r < '0' || r > '9' {
				return nil
			}
			n = n*10 + int(r-'0')
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// downloadTo скачивает файл (без общего таймаута — каналы бывают медленные),
// с прогрессом-процентами через колбэк. Сначала пишется в dst+".part".
func downloadTo(ctx context.Context, url, dst string, progress func(string)) error {
	req, err := newGitHubRequest(ctx, url)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return fmt.Errorf("скачивание: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("скачивание: HTTP %d", resp.StatusCode)
	}
	tmp := dst + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	// единственный владелец файла — эта функция: штатный путь закрывает сам,
	// defer лишь подчищает ранние выходы (повторный close у уже закрытого
	// файла возвращал «file already closed» и ломал обновление после
	// полностью успешного скачивания — v2.0.4–v2.0.5)
	defer f.Close()
	var done int64
	buf := make([]byte, 64*1024)
	lastPct := -1
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := f.Write(buf[:n]); werr != nil {
				return werr
			}
			done += int64(n)
			if total := resp.ContentLength; total > 0 && progress != nil {
				if pct := int(100 * done / total); pct != lastPct {
					lastPct = pct
					progress(fmt.Sprintf("Скачивание… %d%%", pct))
				}
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				break
			}
			return fmt.Errorf("скачивание: %w", rerr)
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	_ = os.Remove(dst) // Rename на Windows не перезаписывает существующий файл
	return os.Rename(tmp, dst)
}
