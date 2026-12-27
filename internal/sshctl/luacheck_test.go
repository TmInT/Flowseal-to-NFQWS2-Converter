package sshctl

import (
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// hexLua — lua-код в том виде, в каком конвертер встраивает его в --lua-init.
func hexLua(src string) string {
	return "--lua-init=assert(loadstring(parse_hex('" + hex.EncodeToString([]byte(src)) + "')))()"
}

// Функции, которых конфиг ждёт от библиотек роутера: всё из --lua-desync минус
// определённые во встроенном lua-коде.
func TestLuaFunctionsNeeded(t *testing.T) {
	conf := "NFQWS_BASE_ARGS=\"--fastpath-workaround=auto\n            " +
		hexLua("function wssize_first_retry(ctx, desync)\nend\n") + "\n            " +
		hexLua("local budgets = {}\n\nfunction wssize_compensate(ctx, desync)\nend\n") + "\"\n" +
		"NFQWS_ARGS_CUSTOM=\"--lua-desync=wssize_first_retry\n            --lua-desync=wssize_compensate\n" +
		"            --lua-desync=wssize_fixer:wsize=1:scale=6\n            --lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero\n" +
		"            --lua-desync=wssize_fixer:repeats=1 --lua-desync=fake:blob=tls:repeats=2\""
	want := []string{"fake", "multidisorder", "wssize_fixer"}
	if got := LuaFunctionsNeeded(conf); !reflect.DeepEqual(got, want) {
		t.Errorf("LuaFunctionsNeeded = %v, want %v", got, want)
	}
	if got := LuaFunctionsNeeded("NFQWS_ARGS_CUSTOM=\"\"\n# нет инстансов\n"); got != nil {
		t.Errorf("LuaFunctionsNeeded без инстансов = %v, want nil", got)
	}
}

// На настоящих конфигах: свои скрипты Flowseal (wssize_first_retry, wssize_compensate,
// quic_upgrade) и функция конвертера (f2n_hfs_alt) встроены в конфиг — от роутера
// нужны только штатные функции zapret2.
func TestLuaFunctionsNeededOnGoldens(t *testing.T) {
	for g, want := range map[string][]string{
		`../../testdata/golden/general (ALT3).conf`:                {"fake"}, // 1.x: f2n_hfs_alt встроен
		`../../testdata/golden2/general (ALT13).conf`:              {"fake", "hostfakesplit", "multidisorder", "multisplit", "wssize"},
		`../../testdata/golden2/general (FAKE TLS AUTO ALT4).conf`: {"fake", "multidisorder", "multisplit", "wssize"}, // quic_upgrade встроен
		`../../testdata/golden2-wsoff/general (ALT13).conf`:        {"fake", "hostfakesplit", "multisplit"},
	} {
		data, err := os.ReadFile(g)
		if err != nil {
			t.Fatal(err)
		}
		if got := LuaFunctionsNeeded(string(data)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: LuaFunctionsNeeded = %v, want %v", g, got, want)
		}
	}
}

// Команда проверки на настоящем sh: функции ищутся и в обычном файле, и в gzip.
func TestLuaCheckCmdOnScratch(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("нет sh — команда проверяется на роутере")
	}
	gzipCmd := "gzip"
	if _, err := exec.LookPath("gzip"); err != nil {
		gzipCmd = "/opt/bin/busybox gzip"
		if _, err := exec.LookPath(gzipCmd); err != nil {
			t.Skip("нет gzip — команда проверяется на роутере")
		}
	}
	run := func(dir string, names ...string) (string, error) {
		cmd := luaCheckCmd(filepath.ToSlash(dir), gzipCmd, names)
		out, err := exec.Command(sh, "-c", cmd).CombinedOutput()
		return string(out), err
	}
	dir := filepath.Join(t.TempDir(), "lua")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "zapret-antidpi.lua"), []byte("-- lib\n\nfunction fake(ctx, desync)\nend\n\nfunction wssize(ctx, desync)\nend\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// вторая библиотека — в gzip, как в пакете
	gzPath := filepath.Join(dir, "zapret-lib.lua.gz")
	gzOut, err := exec.Command(sh, "-c", "printf 'function udplen(ctx, desync)\\nend\\n' | "+gzipCmd+" > '"+filepath.ToSlash(gzPath)+"'").CombinedOutput()
	if err != nil {
		t.Skipf("gzip не сработал (%v): %s", err, gzOut)
	}
	out, err := run(dir, "fake", "wssize", "udplen", "wssize_fixer")
	if err != nil {
		t.Fatalf("cmd: %v: %s", err, out)
	}
	if got := luaCheckMissing(out); !reflect.DeepEqual(got, []string{"wssize_fixer"}) {
		t.Errorf("missing=%v, want [wssize_fixer]: %q", got, out)
	}
	if !strings.Contains(out, luaCheckDone) {
		t.Errorf("в ответе нет признака завершения: %q", out)
	}
	// всё на месте — пустой список
	out, err = run(dir, "fake", "wssize", "udplen")
	if err != nil || len(luaCheckMissing(out)) != 0 {
		t.Errorf("всё есть: err=%v missing=%v", err, luaCheckMissing(out))
	}
	// библиотек нет — нет и функций
	out, err = run(filepath.Join(t.TempDir(), "empty"), "fake")
	if err != nil || !reflect.DeepEqual(luaCheckMissing(out), []string{"fake"}) {
		t.Errorf("без библиотек: err=%v missing=%v", err, luaCheckMissing(out))
	}
}

func TestLuaCheckError(t *testing.T) {
	err := luaCheckError([]string{"multidisorder", "wssize_fixer"}, "1.5.2").Error()
	for _, sub := range []string{"wssize_fixer", "1.5.2", "1.5.4 или новее", "ничего не изменено"} {
		if !strings.Contains(err, sub) {
			t.Errorf("текст ошибки без %q: %s", sub, err)
		}
	}
	err = luaCheckError([]string{"some_new_fn", "fake"}, "").Error()
	for _, sub := range []string{"some_new_fn, fake", "версия не определена", "Обновите пакет nfqws2-keenetic", "ничего не изменено"} {
		if !strings.Contains(err, sub) {
			t.Errorf("текст ошибки без %q: %s", sub, err)
		}
	}
}
