package convert

import (
	"strings"
	"testing"

	lua "github.com/yuin/gopher-lua"
)

// Все 24 пресета Flowseal 2.0 конвертируются без предупреждений — ничего не теряется.
func TestAllPresetsV2WithoutLoss(t *testing.T) {
	names := []string{
		"general", "general (ALT)", "general (ALT2)", "general (ALT3)", "general (ALT4)",
		"general (ALT5)", "general (ALT6)", "general (ALT7)", "general (ALT8)", "general (ALT9)",
		"general (ALT10)", "general (ALT11)", "general (ALT12)", "general (ALT13)", "general (ALT14)",
		"general (EXP)",
		"general (FAKE TLS AUTO)", "general (FAKE TLS AUTO ALT)", "general (FAKE TLS AUTO ALT2)",
		"general (FAKE TLS AUTO ALT3)", "general (FAKE TLS AUTO ALT4)",
		"general (SIMPLE FAKE)", "general (SIMPLE FAKE ALT)", "general (SIMPLE FAKE ALT2)",
	}
	for _, gf := range []string{"disabled", "all"} {
		for _, name := range names {
			t.Run(gf+"/"+name, func(t *testing.T) {
				res, err := Run(Options{
					FlowsealDir: `../../testdata/flowseal2`,
					BatFile:     `../../testdata/flowseal2/` + name + `.bat`,
					Interface:   "eth3",
					Policy:      "nfqws",
					GameFilter:  gf,
					SourceVer:   "2",
				})
				if err != nil {
					t.Fatal(err)
				}
				if res.SourceVer != 2 || res.Source != "zapret2 (winws2.exe)" {
					t.Errorf("SourceVer=%d Source=%q", res.SourceVer, res.Source)
				}
				if len(res.Warnings) > 0 {
					t.Fatalf("предупреждения: %v", res.Warnings)
				}
				if !strings.Contains(res.Conf, "NFQWS_BASE_ARGS=") || !strings.Contains(res.Conf, "MODE_AUTO=") {
					t.Errorf("конфиг неполный")
				}
			})
		}
	}
}

// Раскладка ALT11 2.0 по слотам и свёртывание IP TLS в IPSET. YouTube WS задан явно
// (то же значение, что и по умолчанию) — так в CUSTOM есть и профиль GooglevideoWS.
func TestV2SlotsALT11(t *testing.T) {
	res, err := Run(Options{
		FlowsealDir: `../../testdata/flowseal2`,
		BatFile:     `../../testdata/flowseal2/general (ALT11).bat`,
		Interface:   "eth3", Policy: "nfqws", GameFilter: "disabled", SourceVer: "2",
		YoutubeWS: "ws-disorder",
	})
	if err != nil {
		t.Fatal(err)
	}
	conf := res.Conf
	checks := []struct{ label, sub string }{
		{"NFQWS_ARGS", "--filter-tcp=80,443"},
		{"NFQWS_ARGS", "--lua-desync=multisplit:pos=1:seqovl=661:seqovl_pattern=tls_sferum"},
		{"NFQWS_ARGS_QUIC", "--lua-desync=udplen:increment=32:min=1200:max=1300"},
		{"NFQWS_ARGS_UDP", "--filter-l7=discord,stun"},
		{"NFQWS_ARGS_UDP", "--payload=discord_ip_discovery,stun"},
		{"NFQWS_ARGS_IPSET", "--ipset=/opt/etc/nfqws2/lists/ipset.list"},
		{"NFQWS_ARGS_CUSTOM", "--hostlist-domains=googlevideo.com"},
		{"NFQWS_ARGS_CUSTOM", "--lua-desync=wssize:wsize=1:scale=6"},
		{"NFQWS_ARGS_CUSTOM", "--in-range=-s1"},
		{"NFQWS_ARGS_CUSTOM", "--in-range=x"},
		{"NFQWS_BASE_ARGS", "--ipcache-hostname=1"},
		{"NFQWS_BASE_ARGS", "--blob=zero4:0x00000000"},
		{"NFQWS_BASE_ARGS", "--blob=ACTIVE_DISCORD:0x"},
		{"NFQWS_BASE_ARGS", "--blob=tls_sferum:0x"},
		{"", "TCP_PORTS=80,443,2053,2083,2087,2096,8443"},
		{"", "UDP_PORTS=443,19294:19344,50000:50100"},
	}
	for _, c := range checks {
		sec := conf
		if c.label != "" {
			sec = section(conf, c.label)
		}
		if !strings.Contains(sec, c.sub) {
			t.Errorf("в %s нет %q", c.label, c.sub)
		}
	}
	// IP TLS свёрнут: NFQWS_ARGS_IPSET содержит и ipset, и ipset-exclude
	ipset := section(conf, "NFQWS_ARGS_IPSET")
	if !strings.Contains(ipset, "--ipset-exclude=/opt/etc/nfqws2/lists/ipset_exclude.list") {
		t.Errorf("NFQWS_ARGS_IPSET без exclude: %q", ipset)
	}
	// главный TCP не должен получать списковые аргументы (MODE_AUTO наследуется)
	args := section(conf, "NFQWS_ARGS")
	if strings.Contains(args, "--hostlist") || strings.Contains(args, "--ipset") {
		t.Errorf("главный TCP со списками: %q", args)
	}
	// GooglevideoWS — первый в CUSTOM (приоритет wssize, как в winws2)
	custom := section(conf, "NFQWS_ARGS_CUSTOM")
	wsIdx := strings.Index(custom, "--hostlist-domains=googlevideo.com")
	mediaIdx := strings.Index(custom, "discord.media")
	if wsIdx < 0 || mediaIdx < 0 || wsIdx > mediaIdx {
		t.Errorf("GooglevideoWS должен идти раньше Discord Media в CUSTOM")
	}
}

// general.bat: оба IP-профиля сворачиваются в NFQWS_ARGS_IPSET (цепочки равны главным).
func TestV2FoldGeneral(t *testing.T) {
	res, err := Run(Options{
		FlowsealDir: `../../testdata/flowseal2`,
		BatFile:     `../../testdata/flowseal2/general.bat`,
		Interface:   "eth3", Policy: "nfqws", GameFilter: "disabled", SourceVer: "2",
	})
	if err != nil {
		t.Fatal(err)
	}
	ipset := section(res.Conf, "NFQWS_ARGS_IPSET")
	if !strings.Contains(ipset, "--ipset=") {
		t.Fatalf("general.bat: свёртывания не случилось: %q", ipset)
	}
	for _, l := range res.SlotTable {
		if !strings.Contains(l, "ipset-folded") {
			continue
		}
		return
	}
	t.Errorf("нет свёрнутых слотов: %v", res.SlotTable)
}

// Версия источника: несовпадение явной версии с батником — ошибка с внятным текстом.
func TestV2VersionMismatch(t *testing.T) {
	_, err := Run(Options{
		FlowsealDir: `../../testdata/flowseal2`,
		BatFile:     `../../testdata/flowseal2/general (ALT11).bat`,
		SourceVer:   "1",
	})
	if err == nil || !strings.Contains(err.Error(), "переключите версию") {
		t.Fatalf("want mismatch error, got %v", err)
	}
	// 1.10.4-батник при выборе версии 2 — тоже
	_, err = Run(Options{
		FlowsealDir: `../../testdata/flowseal`,
		BatFile:     `../../testdata/flowseal/general (ALT11).bat`,
		SourceVer:   "2",
	})
	if err == nil || !strings.Contains(err.Error(), "переключите версию") {
		t.Fatalf("want mismatch error, got %v", err)
	}
}

// YouTube WS disabled: без wssize-профиля и без ipcache.
func TestV2YTWSDisabled(t *testing.T) {
	res, err := Run(Options{
		FlowsealDir: `../../testdata/flowseal2`,
		BatFile:     `../../testdata/flowseal2/general (ALT11).bat`,
		Interface:   "eth3", Policy: "nfqws", GameFilter: "disabled", SourceVer: "2",
		YoutubeWS: "disabled",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Conf, "wssize") {
		t.Errorf("disabled: в конфиге есть wssize")
	}
	if strings.Contains(res.Conf, "--ipcache-hostname") {
		t.Errorf("disabled: в конфиге есть ipcache-hostname")
	}
	report := buildReport(Options{BatFile: "x.bat", GameFilter: "disabled", Interface: "eth3", YoutubeWS: "disabled"}, res)
	if !strings.Contains(report, "YouTube WS: **выключен**") {
		t.Errorf("в REPORT нет пометки о выключенном YouTube WS")
	}
	joined := strings.Join(res.Infos, "\n")
	if !strings.Contains(joined, "YouTube WS: выключен") {
		t.Errorf("нет Info о выключенном YouTube WS: %q", joined)
	}
}

// По умолчанию (пустой режим) YouTube WS включён, как в service.bat Flowseal 2.0:
// ws-disorder, профиль GooglevideoWS с масштабом окна scale=6.
func TestV2YTWSDefaultIsFlowseal(t *testing.T) {
	opts := Options{
		FlowsealDir: `../../testdata/flowseal2`,
		BatFile:     `../../testdata/flowseal2/general (ALT11).bat`,
		Interface:   "eth3", Policy: "nfqws", GameFilter: "disabled", SourceVer: "2",
	}
	res, err := Run(opts)
	if err != nil {
		t.Fatal(err)
	}
	explicit, err := Run(Options{
		FlowsealDir: opts.FlowsealDir, BatFile: opts.BatFile, Interface: opts.Interface, Policy: opts.Policy,
		GameFilter: opts.GameFilter, SourceVer: opts.SourceVer, YoutubeWS: "ws-disorder",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Conf != explicit.Conf {
		t.Errorf("выход по умолчанию отличается от явного ws-disorder")
	}
	custom := section(res.Conf, "NFQWS_ARGS_CUSTOM")
	for _, sub := range []string{"--hostlist-domains=googlevideo.com", "--lua-desync=wssize:wsize=1:scale=6", "--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero"} {
		if !strings.Contains(custom, sub) {
			t.Errorf("по умолчанию в CUSTOM нет %q", sub)
		}
	}
	if !strings.Contains(res.Conf, "--ipcache-hostname=1") {
		t.Errorf("по умолчанию нет --ipcache-hostname")
	}
	report := buildReport(opts, res)
	if !strings.Contains(report, "включён по умолчанию") || !strings.Contains(report, "wsize=1:scale=6") {
		t.Errorf("в REPORT нет пояснения про включённый по умолчанию YouTube WS со scale=6")
	}
	joined := strings.Join(res.Infos, "\n")
	if !strings.Contains(joined, "YouTube WS: ws-disorder") || !strings.Contains(joined, "scale=6") {
		t.Errorf("нет Info о YouTube WS по умолчанию: %q", joined)
	}
}

// Включённый режим WS: масштаб окна scale=6 (устойчив к ускорителю роутера и окну
// перехвата connbytes), а не scale=1 у Flowseal; exact — дословно scale=1.
func TestV2YTWSWindowScale(t *testing.T) {
	for _, c := range []struct {
		exact        bool
		want, unwant string
	}{
		{false, "--lua-desync=wssize:wsize=1:scale=6", "--lua-desync=wssize:wsize=1:scale=1"},
		{true, "--lua-desync=wssize:wsize=1:scale=1", "--lua-desync=wssize:wsize=1:scale=6"},
	} {
		opts := Options{
			FlowsealDir: `../../testdata/flowseal2`,
			BatFile:     `../../testdata/flowseal2/general (ALT11).bat`,
			Interface:   "eth3", Policy: "nfqws", GameFilter: "disabled", SourceVer: "2",
			YoutubeWS: "ws-disorder", YoutubeWSExact: c.exact,
		}
		res, err := Run(opts)
		if err != nil {
			t.Fatal(err)
		}
		custom := section(res.Conf, "NFQWS_ARGS_CUSTOM")
		if !strings.Contains(custom, c.want) || strings.Contains(custom, c.unwant) {
			t.Errorf("exact=%v: CUSTOM должен содержать %q и не содержать %q: %q", c.exact, c.want, c.unwant, custom)
		}
		// остальной профиль GooglevideoWS не зависит от масштаба
		for _, sub := range []string{"--lua-desync=wssize_first_retry", "--lua-desync=wssize_compensate",
			"--in-range=-s1", "--in-range=x", "--hostlist-domains=googlevideo.com"} {
			if !strings.Contains(custom, sub) {
				t.Errorf("exact=%v: в CUSTOM нет %q", c.exact, sub)
			}
		}
		if !strings.Contains(res.Conf, "--ipcache-hostname=1") {
			t.Errorf("exact=%v: нет --ipcache-hostname", c.exact)
		}
		// и экземпляры профиля резолвятся в Lua (wssize — штатная функция zapret2)
		v := newLuaVM(t)
		for _, l := range v.loadConf(res.Conf) {
			if _, ok := v.L.GetGlobal(v.fn(l)).(*lua.LFunction); !ok {
				t.Errorf("exact=%v: неизвестная функция %s", c.exact, v.fn(l))
			}
		}
		report := buildReport(opts, res)
		if c.exact {
			if !strings.Contains(report, "no ppe") {
				t.Errorf("в REPORT точного режима нет требования no ppe")
			}
		} else if !strings.Contains(report, "wsize=1:scale=6") {
			t.Errorf("в REPORT нет пояснения про scale=6")
		}
	}
}

// Режимы ws-fake/ws-disorder2 переключают действие в профиле GooglevideoWS.
func TestV2YTWSModes(t *testing.T) {
	cases := map[string]string{
		"ws-fake":      "--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5",
		"ws-disorder2": "--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero",
	}
	for mode, inst := range cases {
		res, err := Run(Options{
			FlowsealDir: `../../testdata/flowseal2`,
			BatFile:     `../../testdata/flowseal2/general.bat`,
			Interface:   "eth3", Policy: "nfqws", GameFilter: "disabled", SourceVer: "2",
			YoutubeWS: mode,
		})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(res.Conf, inst) {
			t.Errorf("%s: нет инстанса %q", mode, inst)
		}
	}
}

// quic_upgrade (general FAKE TLS AUTO ALT4): lua-файл Flowseal встроен hex'ом.
func TestV2QuicUpgradeEmbedded(t *testing.T) {
	res, err := Run(Options{
		FlowsealDir: `../../testdata/flowseal2`,
		BatFile:     `../../testdata/flowseal2/general (FAKE TLS AUTO ALT4).bat`,
		Interface:   "eth3", Policy: "nfqws", GameFilter: "disabled", SourceVer: "2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Conf, "--lua-desync=quic_upgrade") {
		t.Errorf("нет инстанса quic_upgrade")
	}
	// "local quic_v1" — начало quic-upgrade.lua в hex
	if !strings.Contains(res.Conf, "loadstring(parse_hex('6c6f63616c20717569635f7631") {
		t.Errorf("quic-upgrade.lua не встроен в BASE_ARGS")
	}
}

// section — значение переменной конфига (до следующей VARIABLE= или конца).
func section(conf, label string) string {
	start := strings.Index(conf, label+"=\"")
	if start < 0 {
		return ""
	}
	start += len(label) + len("=\"")
	end := strings.Index(conf[start:], "\"\n")
	if end < 0 {
		end = len(conf) - start
	}
	return conf[start : start+end]
}
