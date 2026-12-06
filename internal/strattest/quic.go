// QUIC-проба: жив ли UDP/443 путь до хоста при текущей стратегии/провайдере.
// TCP-проверки тестера QUIC не видят вовсе, а видео всё чаще идёт по HTTP/3 —
// на провайдерах с дропом QUIC стратегия может «работать», а видео — нет.
package strattest

import (
	"context"
	"crypto/rand"
	"net"
	"strconv"
	"time"
)

// quicProbeHosts — хосты пробы. Оба есть в user.list (сток + слияние Flowseal),
// оба обслуживают HTTP/3, поэтому их UDP/443 обрабатывает QUIC-слот стратегии.
// googlevideo.com apex не используется — у него нестабильный A-набор.
var quicProbeHosts = []string{"www.youtube.com", "discord.com"}

// QUICResult — исход пробы одного хоста.
type QUICResult struct {
	Host   string `json:"host"`
	Result string `json:"result"` // StatusOK | StatusError
	MS     int    `json:"ms"`     // время до ответа сервера
}

// buildQUICProbe собирает пакет-пробу Version Negotiation: QUIC long-header
// с зарезервированной версией 0x00000000 (RFC 9000 §17.2.1) — сервер обязан
// ответить пакетом VN. DCID/SCID случайные (длина 8 — минимум для v1),
// добивка до 1200 байт: пакеты короче серверы имеют право молча выбросить.
func buildQUICProbe() []byte {
	p := make([]byte, 1200)
	p[0] = 0xC3 // long header + fixed bit, тип не важен для VN
	// version 0x00000000: p[1..5] уже нули
	p[5] = 8 // длина DCID
	if _, err := rand.Read(p[6:14]); err != nil {
		for i := 6; i < 14; i++ {
			p[i] = byte(i)
		}
	}
	p[14] = 8 // длина SCID
	if _, err := rand.Read(p[15:23]); err != nil {
		for i := 15; i < 23; i++ {
			p[i] = byte(i)
		}
	}
	return p
}

// CheckQUIC проверяет QUIC-путь до host:443. Любой UDP-ответ (Version Negotiation,
// Initial, Retry) означает, что путь жив. UDP теряет пакеты и тихо «отказывается»
// по ICMP, поэтому делается до attempts попыток.
func CheckQUIC(ctx context.Context, host string, timeout time.Duration) (string, int) {
	return checkQUICPort(ctx, host, 443, timeout, 2)
}

func checkQUICPort(ctx context.Context, host string, port int, timeout time.Duration, attempts int) (string, int) {
	raddr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return StatusError, 0
	}
	conn, err := net.DialUDP("udp4", nil, raddr)
	if err != nil {
		return StatusError, 0
	}
	defer conn.Close()
	if ctx.Err() != nil {
		return "", 0
	}
	probe := buildQUICProbe()
	start := time.Now()
	for i := 0; i < attempts && ctx.Err() == nil; i++ {
		if _, err := conn.Write(probe); err != nil {
			if ctx.Err() != nil {
				return "", 0
			}
			return StatusError, 0
		}
		conn.SetReadDeadline(time.Now().Add(timeout))
		buf := make([]byte, 1500)
		n, err := conn.Read(buf)
		if err == nil && n > 0 {
			return StatusOK, int(time.Since(start).Milliseconds())
		}
		if ctx.Err() != nil {
			return "", 0
		}
	}
	return StatusError, 0
}
