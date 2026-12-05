package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"f2n/internal/convert"
)

var updateGolden2 = flag.Bool("update2", false, "перезаписать testdata/golden2 текущим результатом конвертации")

// TestGolden2 — byte-точные goldens для пресетов Flowseal 2.0 (testdata/flowseal2).
// Режимы по умолчанию: GameFilter disabled, YouTube WS ws-disorder (как в service.bat
// Flowseal 2.0). Перегенерация:
//
//	go test -run TestGolden2 -update2 .
func TestGolden2(t *testing.T) {
	goldenDir := `testdata/golden2`
	entries, err := os.ReadDir(goldenDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("no golden files")
	}
	for _, e := range entries {
		name := strings.TrimSuffix(e.Name(), ".conf")
		t.Run(name, func(t *testing.T) {
			opts := convert.Options{
				FlowsealDir: `testdata/flowseal2`,
				BatFile:     filepath.Join(`testdata/flowseal2`, name+".bat"),
				Interface:   "eth3",
				Policy:      "nfqws",
				GameFilter:  "disabled",
				SourceVer:   "2",
				YoutubeWS:   "ws-disorder",
			}
			res, err := convert.Run(opts)
			if err != nil {
				t.Fatal(err)
			}
			if *updateGolden2 {
				if err := os.WriteFile(filepath.Join(goldenDir, e.Name()), []byte(res.Conf), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(filepath.Join(goldenDir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			// git на разных платформах может выгружать файлы с CRLF — нормализуем
			normalize := func(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }
			wantStr := normalize(string(want))
			gotStr := normalize(res.Conf)
			if gotStr != wantStr {
				wantLines := strings.Split(wantStr, "\n")
				gotLines := strings.Split(gotStr, "\n")
				for i := 0; i < len(wantLines) || i < len(gotLines); i++ {
					var w, g string
					if i < len(wantLines) {
						w = wantLines[i]
					}
					if i < len(gotLines) {
						g = gotLines[i]
					}
					if w != g {
						t.Fatalf("line %d differs:\n  want: %q\n  got:  %q", i+1, w, g)
					}
				}
				t.Fatalf("output differs in length: want %d lines, got %d", len(wantLines), len(gotLines))
			}
		})
	}
}
