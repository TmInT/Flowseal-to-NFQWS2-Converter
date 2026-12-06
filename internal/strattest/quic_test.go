package strattest

import (
	"context"
	"net"
	"testing"
	"time"
)

// Пакет-проба: long-header, версия 0 (Version Negotiation), DCID/SCID по 8, добивка до 1200.
func TestBuildQUICProbe(t *testing.T) {
	p := buildQUICProbe()
	if len(p) != 1200 {
		t.Fatalf("len=%d, want 1200", len(p))
	}
	if p[0]&0xC0 != 0xC0 {
		t.Errorf("первый байт %02x: не long header с fixed bit", p[0])
	}
	if p[1]|p[2]|p[3]|p[4] != 0 {
		t.Errorf("версия не нулевая: %x", p[1:5])
	}
	if p[5] != 8 || p[14] != 8 {
		t.Errorf("длины DCID/SCID: %d/%d, want 8/8", p[5], p[14])
	}
	// DCID/SCID случайные: два пакета подряд различаются после заголовка
	q := buildQUICProbe()
	same := true
	for i := 6; i < 23; i++ {
		if p[i] != q[i] {
			same = false
		}
	}
	if same {
		t.Errorf("DCID/SCID не рандомизируются")
	}
}

// Живой UDP-сервер отвечает на полную пробу — путь жив; глухой порт и
// отменённый контекст — соответствующие статусы.
func TestCheckQUICPort(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 1200 {
				continue // короткие пробы не отвечаем, как настоящие серверы
			}
			server.WriteTo([]byte{0x80}, addr) // ответ Version Negotiation
		}
	}()
	port := server.LocalAddr().(*net.UDPAddr).Port

	res, ms := checkQUICPort(context.Background(), "127.0.0.1", port, time.Second, 2)
	if res != StatusOK || ms < 0 {
		t.Fatalf("живой сервер: res=%q ms=%d, want OK", res, ms)
	}

	if res, _ := checkQUICPort(context.Background(), "127.0.0.1", 1, 300*time.Millisecond, 1); res != StatusError {
		t.Errorf("глухой порт: %q, want ERROR", res)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if res, _ := checkQUICPort(ctx, "127.0.0.1", port, time.Second, 2); res != "" {
		t.Errorf("отменённый контекст: res=%q, want пусто", res)
	}
}

// finish считает QUICOK/QUICTotal; в счёт (score) QUIC не входит.
func TestFinishCountsQUIC(t *testing.T) {
	rep := &Report{WithQUIC: true, Results: []*StrategyResult{{
		Name:          "s",
		Started:       true,
		rounds:        1,
		Targets:       []TargetResult{{Name: "t", HTTP: StatusOK, TLS12: StatusOK, TLS13: StatusOK}},
		QUIC:          []QUICResult{{Host: "a", Result: StatusOK}, {Host: "b", Result: StatusError}},
		StandardOK:    3,
		StandardTotal: 3,
	}}}
	rep.finish()
	s := rep.Results[0]
	if s.QUICOK != 1 || s.QUICTotal != 2 {
		t.Fatalf("QUIC %d/%d, want 1/2", s.QUICOK, s.QUICTotal)
	}
	if s.Score != 100 {
		t.Errorf("score=%d: QUIC не должен влиять на счёт", s.Score)
	}
}
