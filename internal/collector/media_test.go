package collector

import (
	"testing"
	"time"
)

func TestLooksRTP(t *testing.T) {
	rtp := []byte{0x80, 111, 0, 1, 0, 0, 0, 160, 0xde, 0xad, 0xbe, 0xef, 1, 2, 3}
	if ssrc, ok := looksRTP(rtp); !ok || ssrc != 0xdeadbeef {
		t.Fatalf("RTP не узнан: %x %v", ssrc, ok)
	}
	rtcp := []byte{0x81, 200, 0, 6, 0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0}
	if _, ok := looksRTP(rtcp); !ok {
		t.Fatal("RTCP не узнан")
	}
	for name, b := range map[string][]byte{
		"STUN":       {0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0},
		"QUIC long":  {0xc3, 0, 0, 0, 1, 8, 0, 0, 0, 0, 0, 0},
		"QUIC short": {0x43, 0, 0, 0, 1, 8, 0, 0, 0, 0, 0, 0},
		"DTLS":       {0x17, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 0, 0},
		"короткий":   {0x80, 111},
		"тип 50":     {0x80, 50, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0},
	} {
		if _, ok := looksRTP(b); ok {
			t.Errorf("%s принят за RTP", name)
		}
	}
}

func TestRTPTracker(t *testing.T) {
	var r rtpTracker
	now := time.Unix(1000, 0)
	pkt := []byte{0x80, 111, 0, 1, 0, 0, 0, 160, 0, 0, 0, 7}
	for i := range rtpNeed - 1 {
		r.see(50000, pkt, now.Add(time.Duration(i)*20*time.Millisecond))
	}
	if r.is("50000", now) {
		t.Fatal("поверили раньше времени")
	}
	r.see(50000, pkt, now)
	if !r.is("50000", now) || r.is("50001", now) {
		t.Fatal("порт с RTP не отмечен")
	}
	if r.is("50000", now.Add(time.Minute)) {
		t.Fatal("старая отметка не забыта")
	}
}

// feed подаёт поток с заданной скоростью: замер каждые 500 мс.
func feed(w *streamWatch, start time.Time, secs float64, conns func(i int) []Connection) (events []string, end time.Time) {
	n := int(secs * 2)
	for i := 0; i <= n; i++ {
		end = start.Add(time.Duration(i) * 500 * time.Millisecond)
		for _, e := range w.add(end, conns(i), nil) {
			events = append(events, e.Title+": "+e.Text)
		}
	}
	return events, end
}

func call(i int, bps, pps uint64) Connection {
	return Connection{PID: 42, Process: "zoom.us", App: "zoom.us", Proto: "udp4", Scope: "internet",
		LocalAddr: "192.0.2.10", LocalPort: "61000", RemoteAddr: "203.0.113.5", RemotePort: "8801",
		BytesIn: uint64(i) * bps / 2, BytesOut: uint64(i) * bps / 2, PacketsIn: uint64(i) * pps / 2, PacketsOut: uint64(i) * pps / 2}
}

func TestStreamDetected(t *testing.T) {
	w := newStreamWatch()
	start := time.Unix(1000, 0)
	ev, _ := feed(w, start, 4, func(i int) []Connection { return []Connection{call(i, 150_000, 150)} })
	if len(ev) != 0 {
		t.Fatalf("поток назван раньше времени: %v", ev)
	}
	ev, end := feed(w, start.Add(4500*time.Millisecond), 8, func(i int) []Connection { return []Connection{call(i+9, 150_000, 150)} })
	if len(ev) != 1 || ev[0] != "Идёт звонок: zoom.us · видео, отправка и приём · Zoom · 203.0.113.5" {
		t.Fatalf("события: %v", ev)
	}
	list := w.listAt(end)
	if len(list) != 1 || list[0].Kind != "call" || list[0].Media != "video" || list[0].Dir != "both" {
		t.Fatalf("список: %+v", list)
	}
	// Повторно о той же программе не уведомляем.
	w2 := w
	ev, _ = feed(w2, end.Add(30*time.Second), 10, func(i int) []Connection {
		c := call(i, 150_000, 150)
		c.LocalPort = "61001"
		return []Connection{c}
	})
	if len(ev) != 0 {
		t.Fatalf("повторное уведомление: %v", ev)
	}
}

func TestStreamIgnored(t *testing.T) {
	cases := map[string]func(i int) Connection{
		"QUIC 443": func(i int) Connection { c := call(i, 500_000, 400); c.RemotePort = "443"; return c },
		"VPN":      func(i int) Connection { c := call(i, 500_000, 400); c.RemotePort = "51820"; return c },
		"VPN app": func(i int) Connection {
			c := call(i, 500_000, 400)
			c.App, c.RemotePort = "Tailscale", "41641"
			return c
		},
		"слабый":   func(i int) Connection { return call(i, 2_000, 20) },
		"TCP сайт": func(i int) Connection { c := call(i, 500_000, 400); c.Proto = "tcp4"; c.RemotePort = "8080"; return c },
		"lo0":      func(i int) Connection { c := call(i, 500_000, 400); c.Interface = "lo0"; return c },
	}
	for name, f := range cases {
		w := newStreamWatch()
		if ev, _ := feed(w, time.Unix(1000, 0), 15, func(i int) []Connection { return []Connection{f(i)} }); len(ev) != 0 {
			t.Errorf("%s: %v", name, ev)
		}
	}
}

func TestStreamGapResets(t *testing.T) {
	w := newStreamWatch()
	start := time.Unix(1000, 0)
	// Поток идёт рывками по 4 секунды с паузами 4 секунды: это не звонок.
	total := 0
	for k := range 4 {
		ev, _ := feed(w, start.Add(time.Duration(k)*8*time.Second), 4, func(i int) []Connection {
			c := call(i+k*100, 150_000, 150)
			return []Connection{c}
		})
		total += len(ev)
	}
	if total != 0 {
		t.Fatalf("рывки приняты за поток: %d", total)
	}
}

func TestClassifyStream(t *testing.T) {
	for _, tc := range []struct {
		c              Connection
		rtp            bool
		protocol, kind string
	}{
		{Connection{Proto: "udp4", RemotePort: "7000", App: "Music"}, false, "AirPlay", "airplay"},
		{Connection{Proto: "udp4", RemotePort: "62000", App: "AirPlayXPCHelper"}, false, "AirPlay", "airplay"},
		{Connection{Proto: "udp4", RemotePort: "3478", App: "Google Chrome"}, false, "STUN/TURN (WebRTC)", "call"},
		{Connection{Proto: "udp4", RemotePort: "50000", App: "Telegram"}, true, "RTP", "call"},
		{Connection{Proto: "udp6", RemotePort: "50000", App: "VLC"}, false, "UDP", "stream"},
		{Connection{Proto: "tcp4", RemotePort: "1935", App: "OBS"}, false, "RTMP", "broadcast"},
		{Connection{Proto: "udp4", RemotePort: "3478", App: "Zoom"}, true, "STUN/TURN (WebRTC) · RTP", "call"},
	} {
		p, k := classifyStream(tc.c, tc.rtp)
		if p != tc.protocol || k != tc.kind {
			t.Errorf("%+v: %s %s, ждали %s %s", tc.c, p, k, tc.protocol, tc.kind)
		}
	}
}

func TestGuessMedia(t *testing.T) {
	if m := guessMedia(8000, 8000, 50, 50); m != "audio" {
		t.Errorf("голос: %s", m)
	}
	if m := guessMedia(250_000, 20_000, 300, 60); m != "video" {
		t.Errorf("видео: %s", m)
	}
	if m := guessMedia(200_000, 0, 0, 0); m != "video" {
		t.Errorf("без пакетов: %s", m)
	}
}

func TestSensorEvents(t *testing.T) {
	w := &sensorWatch{muted: map[string]time.Time{}}
	now := time.Unix(1000, 0)
	ev := w.add(now, sensorReading{MicOn: true, MicApps: []string{"FaceTime"}, MicAppsKnown: true, MicDevs: []string{"Микрофон MacBook"}})
	if len(ev) != 1 || ev[0].Kind != "mic" || ev[0].Text != "Приложение: FaceTime · Микрофон MacBook" {
		t.Fatalf("микрофон: %+v", ev)
	}
	// То же состояние: молчим.
	if ev := w.add(now.Add(2*time.Second), sensorReading{MicOn: true, MicApps: []string{"FaceTime"}}); len(ev) != 0 {
		t.Fatalf("повтор: %+v", ev)
	}
	// Включилась камера: приложение берём у микрофона и помечаем как догадку.
	ev = w.add(now.Add(4*time.Second), sensorReading{CameraOn: true, MicOn: true, MicApps: []string{"FaceTime"}})
	if len(ev) != 1 || ev[0].Kind != "camera" || ev[0].Text != "Вероятно: FaceTime" || !w.camera.AppsGuess {
		t.Fatalf("камера: %+v", ev)
	}
	if !w.mic.Since.Equal(now) {
		t.Fatalf("время включения микрофона сбилось: %v", w.mic.Since)
	}
	// Камера без звука: ОС не называет приложение.
	w2 := &sensorWatch{muted: map[string]time.Time{}}
	ev = w2.add(now, sensorReading{CameraOn: true})
	if len(ev) != 1 || ev[0].Text != "Какое приложение, ОС не сообщает" {
		t.Fatalf("камера без приложения: %+v", ev)
	}
	// Выключили и сразу включили (переключение устройства): одно уведомление.
	w2.add(now.Add(time.Second), sensorReading{})
	if ev := w2.add(now.Add(2*time.Second), sensorReading{CameraOn: true}); len(ev) != 0 {
		t.Fatalf("мигание: %+v", ev)
	}
}
