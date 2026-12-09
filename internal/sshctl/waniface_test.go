package sshctl

import "testing"

func TestParseWanIfaces(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want []string
	}{
		{
			name: "ip route, один интерфейс",
			out:  "default via 192.168.1.1 dev eth3\n",
			want: []string{"eth3"},
		},
		{
			name: "ppp-подключение без via",
			out:  "default dev ppp0 scope link\n",
			want: []string{"ppp0"},
		},
		{
			name: "VLAN-сабинтерфейс",
			out:  "default via 10.0.0.1 dev eth2.4\n",
			want: []string{"eth2.4"},
		},
		{
			name: "IPv4 и IPv6 на одном интерфейсе — дубликат убирается",
			out: "default via 192.168.1.1 dev eth3\n" +
				"default via fe80::1 dev eth3 metric 512\n",
			want: []string{"eth3"},
		},
		{
			name: "Multi-WAN — порядок сохранён",
			out: "default via 192.168.1.1 dev eth3\n" +
				"default via 10.0.0.1 dev ppp0 metric 20\n",
			want: []string{"eth3", "ppp0"},
		},
		{
			name: "route -n без утилиты ip",
			out: "Kernel IP routing table\n" +
				"Destination     Gateway         Genmask         Flags Metric Ref    Use Iface\n" +
				"0.0.0.0         192.168.1.1     0.0.0.0         UG    0      0        0 eth3\n",
			want: []string{"eth3"},
		},
		{
			name: "мусорные строки игнорируются",
			out: "ip: bad command\n" +
				"192.168.1.0/24 dev eth3 proto kernel scope link\n" +
				"default via 192.168.1.1 dev eth3\n",
			want: []string{"eth3"},
		},
		{
			name: "подозрительные токены отбрасываются",
			out:  "default via 1.2.3.4 dev `evil`\ndefault via 1.2.3.4 dev toollongname16chars\n",
			want: []string{},
		},
		{
			name: "пустой вывод",
			out:  "",
			want: []string{},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseWanIfaces(tc.out)
			if len(got) != len(tc.want) {
				t.Fatalf("ParseWanIfaces(%q) = %v, нужно %v", tc.out, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("ParseWanIfaces(%q) = %v, нужно %v", tc.out, got, tc.want)
				}
			}
		})
	}
}

func TestPatchISPInterface(t *testing.T) {
	// форма F2N (одинарные кавычки)
	conf := "# header\nISP_INTERFACE='eth3'\nNFQWS_ARGS='x'\n"
	got, ok := PatchISPInterface(conf, "ppp0")
	if !ok || got != "# header\nISP_INTERFACE='ppp0'\nNFQWS_ARGS='x'\n" {
		t.Fatalf("PatchISPInterface (F2N) = %q, ok=%v", got, ok)
	}
	// форма стока (двойные кавычки)
	conf = "# comment\nISP_INTERFACE=\"eth3 nwg1\"\n"
	got, ok = PatchISPInterface(conf, "eth3")
	if !ok || got != "# comment\nISP_INTERFACE='eth3'\n" {
		t.Fatalf("PatchISPInterface (сток) = %q, ok=%v", got, ok)
	}
	// строки нет — конфиг не меняется
	conf = "# только аргументы\nNFQWS_ARGS='x'\n"
	got, ok = PatchISPInterface(conf, "ppp0")
	if ok || got != conf {
		t.Fatalf("PatchISPInterface (нет строки) изменил конфиг: %q, ok=%v", got, ok)
	}
}

func TestISPInterfaceValue(t *testing.T) {
	if v := ISPInterfaceValue("x\nISP_INTERFACE='eth3'\n"); v != "eth3" {
		t.Fatalf("ISPInterfaceValue (одинарные) = %q", v)
	}
	if v := ISPInterfaceValue("ISP_INTERFACE=\"eth3 nwg1\"\n"); v != "eth3 nwg1" {
		t.Fatalf("ISPInterfaceValue (двойные) = %q", v)
	}
	if v := ISPInterfaceValue("NFQWS_ARGS='x'\n"); v != "" {
		t.Fatalf("ISPInterfaceValue (нет строки) = %q", v)
	}
}
