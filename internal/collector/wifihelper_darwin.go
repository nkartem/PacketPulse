//go:build darwin

package collector

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
)

// Помощник PacketPulse Wi-Fi (helper/wifi) получает от macOS разрешение на
// геолокацию и поэтому видит имена сетей. Он пишет их в файл в домашней
// папке пользователя, а агент (даже под sudo) читает этот файл.

type helperNet struct {
	SSID     string `json:"ssid"`
	BSSID    string `json:"bssid"`
	RSSI     int    `json:"rssi"`
	Noise    int    `json:"noise"`
	Channel  int    `json:"channel"`
	Band     string `json:"band"`
	Width    string `json:"width"`
	Security string `json:"security"`
	IE       []byte `json:"ie"` // base64
}

type helperOut struct {
	UpdatedAt time.Time   `json:"updatedAt"`
	Auth      string      `json:"auth"`
	Interface string      `json:"interface"`
	SSID      string      `json:"ssid"`
	BSSID     string      `json:"bssid"`
	Networks  []helperNet `json:"networks"`
	Error     string      `json:"error"`
}

// DataDir это папка, где лежит история, если не указать другую.
func DataDir() string { return helperDir() }

// helperDir это папка помощника в домашней папке того, кто запустил агента.
func helperDir() string {
	home := ""
	if su := os.Getenv("SUDO_USER"); su != "" {
		if u, err := user.Lookup(su); err == nil {
			home = u.HomeDir
		}
	}
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	return filepath.Join(home, "Library", "Application Support", "PacketPulse")
}

const helperMax = 4 << 20

// readHelperFile читает файл помощника. Папка принадлежит пользователю, поэтому
// вместо файла там может лежать ссылка, канал или что-то огромное.
func readHelperFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > helperMax {
		return nil, errors.New("файл помощника Wi-Fi не похож на настоящий")
	}
	return io.ReadAll(io.LimitReader(f, helperMax))
}

// applyHelper подставляет имена сетей от помощника и пишет его состояние
// в info.Helper: running, denied, notDetermined или пусто (не запущен).
func applyHelper(info *WiFiInfo) {
	dir := helperDir()
	if _, err := os.Stat(dir); err != nil {
		return // помощник ни разу не запускался
	}
	// Просим помощника отсканировать эфир (он смотрит на время изменения файла).
	now := time.Now()
	ts := unix.NsecToTimeval(now.UnixNano())
	if err := unix.Lutimes(filepath.Join(dir, "wifi-request"), []unix.Timeval{ts, ts}); err != nil {
		// Lutimes и O_EXCL не идут по ссылкам: агент может работать от root, а папка принадлежит пользователю.
		if f, err := os.OpenFile(filepath.Join(dir, "wifi-request"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644); err == nil {
			f.Close()
		}
	}
	b, err := readHelperFile(filepath.Join(dir, "wifi.json"))
	if err != nil {
		return
	}
	var h helperOut
	if json.Unmarshal(b, &h) != nil || time.Since(h.UpdatedAt) > 2*time.Minute {
		return // помощник давно молчит: скорее всего, закрыт
	}
	info.Helper = h.Auth
	if h.Auth != "authorized" {
		return
	}
	info.Helper = "running"
	if info.Interface != "" && h.Interface != "" && h.Interface != info.Interface {
		return
	}
	if h.SSID != "" {
		info.SSID, info.Redacted = h.SSID, false
	}
	if h.BSSID != "" {
		info.BSSID = h.BSSID
	}
	if len(h.Networks) == 0 {
		return
	}
	// Список соседей берём у помощника (в нём есть имена и BSSID), а стандарт
	// (802.11ax и т. п.) дополняем из system_profiler по каналу и сигналу.
	old := info.Nearby
	used := make([]bool, len(old))
	nearby := make([]WiFiNetwork, 0, len(h.Networks))
	for _, n := range h.Networks {
		rssi, noise := n.RSSI, n.Noise
		w := WiFiNetwork{SSID: n.SSID, BSSID: n.BSSID, Channel: strconv.Itoa(n.Channel), Band: n.Band,
			Width: n.Width, Security: n.Security, RSSI: &rssi, ie: n.IE}
		if noise != 0 {
			w.Noise = &noise
		}
		for i, o := range old {
			if !used[i] && o.Channel == w.Channel && (o.RSSI == nil || *o.RSSI == rssi) {
				used[i] = true
				w.PHYMode = o.PHYMode
				if w.Security == "" {
					w.Security = o.Security
				}
				break
			}
		}
		nearby = append(nearby, w)
	}
	info.Nearby = nearby
}
