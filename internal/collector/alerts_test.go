package collector

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nkartem/PacketPulse/internal/store"
)

func TestInternetLossIsReportedOnce(t *testing.T) {
	var w netWatch
	var got []string
	now := t0
	see := func(ok bool) {
		now = now.Add(10 * time.Second)
		if e := w.observe(ok, now); e != nil {
			got = append(got, e.Kind+" "+e.Text)
		}
	}
	for _, ok := range []bool{false, false, false, false} {
		see(ok) // интернета не было с самого запуска: сравнивать не с чем
	}
	for _, ok := range []bool{true, false, true, false, false, false, false, false, true, true} {
		see(ok)
	}
	if len(got) != 2 || !strings.HasPrefix(got[0], "offline") || !strings.HasPrefix(got[1], "online") || !strings.Contains(got[1], "50 с") {
		t.Errorf("события: %q", got)
	}
}

func TestUnusualUpload(t *testing.T) {
	const mb = 1 << 20
	cases := []struct {
		name    string
		sent    uint64
		typical float64
		want    int
	}{
		{"мало", 50 * mb, 0, 0},
		{"много, раньше не отправляла", 150 * mb, 0, 1},
		{"много, но для неё это обычно", 150 * mb, 100 * mb, 0},
		{"намного больше обычного", 900 * mb, 100 * mb, 1},
	}
	for _, c := range cases {
		u := newUploadWatch()
		for i := range 5 { // отправка растянута на 5 минут
			u.add([]upload{{minute: t0.Add(time.Duration(i) * time.Minute), app: "Backup", pid: 5, path: "/opt/backup", bytes: c.sent / 5}})
		}
		typical := func(string) float64 { return c.typical }
		now := t0.Add(5 * time.Minute)
		if got := u.check(now, typical); len(got) != c.want {
			t.Errorf("%s: событий %d, нужно %d", c.name, len(got), c.want)
		}
		if got := u.check(now.Add(time.Minute), typical); len(got) != 0 {
			t.Errorf("%s: повтор уведомления", c.name)
		}
	}
}

func TestUploadWindowIsTenMinutes(t *testing.T) {
	u := newUploadWatch()
	u.add([]upload{{minute: t0, app: "A", bytes: 500 << 20}})
	if got := u.check(t0.Add(30*time.Minute), func(string) float64 { return 0 }); len(got) != 0 {
		t.Errorf("старая отправка: %+v", got)
	}
}

// Копия PacketPulse с тестом скорости не тревога, но чужая программа под тем же
// именем за ней не прячется.
func TestUploadOfAgentCopy(t *testing.T) {
	never := func(string) float64 { return 0 }
	u := newUploadWatch()
	u.add([]upload{{minute: t0, app: "pp", pid: 1, own: true, bytes: 200 << 20}, {minute: t0, app: "pp", pid: 2, bytes: 50 << 20}})
	got := u.check(t0.Add(time.Minute), never)
	if len(got) != 1 || got[0].Kind != ownKind || !got[0].Read || got[0].Details.Copy != copySame {
		t.Fatalf("%+v", got)
	}
	u.add([]upload{{minute: t0, app: "pp", pid: 2, bytes: 30 << 20}, {minute: t0, app: "pp", pid: 3, path: "/x/pp", bytes: 90 << 20}})
	got = u.check(t0.Add(time.Minute), never)
	if len(got) != 1 || got[0].Kind != "upload" || got[0].Read {
		t.Fatalf("%+v", got)
	}
	if d := got[0].Details; d.App != "pp" || d.Bytes != 170<<20 || len(d.PIDs) != 2 || d.PIDs[0] != 3 || d.Path != "/x/pp" || d.Copy != "" {
		t.Errorf("%+v", d)
	}
}

func TestNewDeviceOnKnownNetwork(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "pp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	router := Device{IP: "192.168.0.1", MAC: "r1", IsRouter: true, Online: true}
	self := Device{IP: "192.168.0.2", MAC: "me", IsSelf: true, Online: true}
	tv := Device{IP: "192.168.0.3", MAC: "tv", Online: true, Vendor: "Samsung"}
	phone := Device{IP: "192.168.0.4", MAC: "ph", Online: true, RandomMAC: true}
	lan := func(d ...Device) LANInfo { return LANInfo{Devices: append([]Device{router, self}, d...)} }
	w := deviceWatch{st: st}
	check := func(after time.Duration, l LANInfo, want int, what string) []store.Event {
		t.Helper()
		ev, err := w.check(t0.Add(after), l)
		if err != nil {
			t.Fatal(err)
		}
		if len(ev) != want {
			t.Errorf("%s: событий %d, нужно %d", what, len(ev), want)
		}
		return ev
	}
	check(0, lan(), 0, "первое знакомство с сетью")
	check(5*time.Minute, lan(tv), 0, "первые минуты: запоминаем молча")
	check(time.Hour, lan(tv, phone), 0, "первый раз: ждём подтверждения и имени")
	ev := check(time.Hour+20*time.Second, lan(tv, phone), 1, "новый телефон")
	if len(ev) == 1 && !strings.Contains(ev[0].Text, "192.168.0.4") {
		t.Errorf("текст: %q", ev[0].Text)
	}
	check(2*time.Hour, lan(tv, phone), 0, "телефон уже знаком")

	w = deviceWatch{st: st} // перезапуск агента
	check(3*time.Hour, lan(tv, phone), 0, "после перезапуска все знакомы")
	router.MAC = "cafe"
	check(4*time.Hour, lan(tv, phone), 0, "другая сеть: запоминаем молча")
}

func TestCustomDeviceName(t *testing.T) {
	c := New(time.Minute)
	c.SetDeviceNames(map[string]string{"aa:bb:cc:dd:ee:0f": "Телевизор"})
	mac, ok := ParseMAC("AA:BB:cc:dd:ee:f") // macOS пишет без ведущих нулей
	if !ok || c.deviceName(mac) != "Телевизор" {
		t.Errorf("%q %v", mac, ok)
	}
}
