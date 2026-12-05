package flowseal

import (
	"testing"
)

func TestDetectVersion(t *testing.T) {
	v, err := DetectVersion(`../../testdata/flowseal2/general (ALT11).bat`)
	if err != nil || v != 2 {
		t.Fatalf("v=%d err=%v, want 2", v, err)
	}
	v, err = DetectVersion(`../../testdata/flowseal/general (ALT11).bat`)
	if err != nil || v != 1 {
		t.Fatalf("v=%d err=%v, want 1", v, err)
	}
}

// Структура ALT11 из Flowseal 2.0: 9 профилей + шаблоны i/h (резолвятся).
func TestParseBatV2Structure(t *testing.T) {
	p, err := ParseBatV2(`../../testdata/flowseal2/general (ALT11).bat`, "1024-65535", "1024-65535", "ws-disorder")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("profiles=%d wfTCP=%v wfUDP=%v globals=%v inline=%v lua=%v warns=%v",
		len(p.Profiles), p.WfTCP, p.WfUDP, p.Globals, p.Inline, p.LuaFiles, p.Warns)
	for _, pr := range p.Profiles {
		t.Logf("#%d name=%q tcp=%v udp=%v l7=%v chain=%d hosts=%v ipset=%v excl=%v game=%v",
			pr.Index, pr.Name, pr.FilterTCP, pr.FilterUDP, pr.FilterL7, len(pr.Chain),
			pr.HostlistFiles, pr.IpsetFiles, pr.IpsetExcludeFiles, pr.GamePorts)
	}
	if len(p.Profiles) != 10 {
		t.Fatalf("profiles=%d, want 10 (9 своих + GooglevideoWS)", len(p.Profiles))
	}
	if len(p.WfTCP) == 0 || len(p.WfUDP) == 0 {
		t.Fatalf("wf ports lost: %v %v", p.WfTCP, p.WfUDP)
	}
	if !p.GameUsed {
		t.Fatalf("GameUsed not detected")
	}
	if len(p.Inline) == 0 || p.Inline[0] != "--blob=zero4:0x00000000" {
		t.Fatalf("inline blob: %v", p.Inline)
	}
	if len(p.Globals) == 0 || p.Globals[0] != "--ipcache-hostname=1" {
		t.Fatalf("globals: %v", p.Globals)
	}
	// шаблоны i/h не должны попасть в профили
	for _, pr := range p.Profiles {
		if pr.Name == "" {
			t.Errorf("профиль #%d без имени", pr.Index)
		}
	}
	// шаблон h принёс exclude-списки в Domain Quic
	found := false
	for _, pr := range p.Profiles {
		if pr.Name == "Domain Quic" {
			found = true
			if len(pr.IpsetExcludeFiles) == 0 || len(pr.HostlistExclude) == 0 {
				t.Errorf("Domain Quic: импорт шаблонов потерян: excl=%v hExcl=%v", pr.IpsetExcludeFiles, pr.HostlistExclude)
			}
			if len(pr.Chain) != 4 { // payload + fake + fake + udplen
				t.Errorf("Domain Quic: chain=%d: %v", len(pr.Chain), pr.Chain)
			}
		}
	}
	if !found {
		t.Fatalf("профиль Domain Quic не найден")
	}
	// GooglevideoWS: wssize-профиль YouTube WS на месте Domain Quic (позиция %YoutubeWSProfile%)
	if p.Profiles[0].Name != "GooglevideoWS" {
		t.Errorf("первый профиль = %q, want GooglevideoWS", p.Profiles[0].Name)
	}
	if len(p.LuaFiles) != 2 || p.LuaFiles[0] != "wssize-compensate.lua" || p.LuaFiles[1] != "wssize-retry.lua" {
		t.Errorf("LuaFiles=%v, want wssize-compensate.lua + wssize-retry.lua", p.LuaFiles)
	}
}

// Выключенный YouTube WS: ни глобальных опций, ни профиля.
func TestParseBatV2YTWSDisabled(t *testing.T) {
	p, err := ParseBatV2(`../../testdata/flowseal2/general (ALT11).bat`, "", "", "disabled")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Globals) != 0 {
		t.Errorf("globals=%v, want пусто", p.Globals)
	}
	for _, pr := range p.Profiles {
		if pr.Name == "GooglevideoWS" {
			t.Errorf("GooglevideoWS не должен существовать при disabled")
		}
	}
	if len(p.Profiles) != 9 {
		t.Errorf("profiles=%d, want 9 (без GooglevideoWS)", len(p.Profiles))
	}
	// gf=disabled: порты %GameFilter% развернулись в пустоту, профили помечены game
	for _, pr := range p.Profiles {
		if pr.Name == "GameFilter TCP" && !pr.GamePorts {
			t.Errorf("GameFilter TCP без пометки game")
		}
	}
}
