package collector

import (
	"strings"

	"github.com/nkartem/PacketPulse/internal/store"
)

// Определение устройства по доменам, к которым оно ходит. Нужно для устройств
// со случайным MAC и без открытых портов (современные телефоны): по ARP и
// портам их не узнать, а вот по трафику — часто можно. Работает только с теми
// адресатами, что собраны во время ручного перехвата «Смотреть трафик».

// watchStore — база для сохранения трафика и опознавалок устройств. Ставится
// монитором при запуске агента; без неё перехват просто не пишется в базу.
var watchStore *store.Store

type brandRule struct {
	needles []string // кусок имени хоста
	typ     string   // ключ типа (как в typeLabels)
	os      string
	brand   string
	why     string
}

// Порядок важен: бренды конкретнее общих признаков ОС, поэтому идут первыми.
var brandRules = []brandRule{
	{[]string{"heytap", "oppomobile", "coloros", "realme", "oneplus"}, "phone", "Android", "OPPO / Realme / OnePlus", "домены HeyTap/ColorOS"},
	{[]string{"samsungcloud", "samsungapps", "samsungqbe", "samsung-com", "ospserver", "samsungdm", "samsung.com"}, "phone", "Android", "Samsung", "домены Samsung"},
	{[]string{"miui", "xiaomi", "miwifi", "mi.com", "redmi", "poco"}, "phone", "Android", "Xiaomi / Redmi / POCO", "домены Xiaomi"},
	{[]string{"huawei", "hicloud", "dbankcloud", "honor"}, "phone", "Android", "Huawei / Honor", "домены Huawei"},
	{[]string{"vivoglobal", "vivo.com.cn", "bbkmobile"}, "phone", "Android", "vivo", "домены vivo"},
	{[]string{"push.apple.com", "icloud.com", "mzstatic.com", "aaplimg.com", "itunes.apple", "gateway.icloud", "apple.com"}, "phone", "iOS / iPadOS", "Apple", "домены Apple"},
	{[]string{"msftconnecttest", "msftncsi", "windowsupdate", "update.microsoft", "login.live.com"}, "computer", "Windows", "", "домены Windows"},
}

// андроидные признаки без привязки к бренду
var androidHints = []string{"connectivitycheck.gstatic", "android.clients.google", "play.googleapis", "mtalk.google", "gvt1.com", "gvt2.com", "clients3.google", "googleapis.com"}

// identifyFromHosts выводит тип/ОС/бренд устройства из имён хостов.
func identifyFromHosts(hosts []string) (typ, os, brand string, why []string) {
	seen := map[string]bool{}
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			why = append(why, s)
		}
	}
	lower := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if h != "" {
			lower = append(lower, strings.ToLower(h))
		}
	}
	for _, r := range brandRules {
		if hostsMatch(lower, r.needles) {
			typ, os, brand = r.typ, r.os, r.brand
			add(r.why)
			break
		}
	}
	if os == "" && hostsMatch(lower, androidHints) {
		typ, os = "phone", "Android"
		add("сервисы Google/Android")
	}
	return typ, os, brand, why
}

func hostsMatch(hosts, needles []string) bool {
	for _, h := range hosts {
		for _, n := range needles {
			if strings.Contains(h, n) {
				return true
			}
		}
	}
	return false
}

// applyDevID подмешивает в паспорт устройства то, что выведено по его трафику
// (и сохранено в базе), если по портам тип определить не удалось. Так телефон
// со случайным MAC всё равно получает тип и бренд.
func applyDevID(d *Device) {
	if d.MAC == "" || watchStore == nil {
		return
	}
	id, ok := watchStore.DevID(d.MAC)
	if !ok {
		return
	}
	if d.FP == nil {
		d.FP = &Fingerprint{}
	}
	fp := d.FP
	if fp.Type == "" && id.Type != "" {
		fp.Type = id.Type
		fp.TypeLabel = typeLabels[id.Type]
		if fp.Confidence == "" {
			fp.Confidence = "по трафику"
		}
	}
	if fp.OS == "" && id.OS != "" {
		fp.OS = id.OS
	}
	if fp.Model == "" && id.Brand != "" {
		fp.Model = id.Brand
	}
	for _, w := range id.Why {
		fp.Why = append(fp.Why, "по трафику: "+w)
	}
	if d.RandomMAC {
		fp.Why = append(fp.Why, "MAC случайный — по нему производителя не узнать, поэтому смотрим на трафик")
	}
}

// applyManualType ставит тип устройства, заданный пользователем вручную. Он
// важнее любого автоопределения, поэтому перекрывает тип из портов и трафика.
func applyManualType(d *Device, typ string) {
	if d.FP == nil {
		d.FP = &Fingerprint{}
	}
	d.FP.Type = typ
	d.FP.TypeLabel = typeLabels[typ]
	d.FP.Confidence = "вручную"
}

// applyDHCPVendor достаёт подсказку об ОС/типе из vendor class (DHCP option 60):
// например "android-dhcp-14" или "MSFT 5.0". Не трогает то, что уже известно
// точнее (ручной тип, опознавалку по трафику).
func applyDHCPVendor(d *Device, vendor string) {
	if vendor == "" {
		return
	}
	if d.FP == nil {
		d.FP = &Fingerprint{}
	}
	fp := d.FP
	low := strings.ToLower(vendor)
	typ, os := "", ""
	switch {
	case strings.Contains(low, "android"):
		typ, os = "phone", "Android"
	case strings.Contains(low, "msft"):
		typ, os = "computer", "Windows"
	case strings.Contains(low, "dhcpcd") || strings.Contains(low, "udhcp"):
		os = "Linux"
	}
	if fp.Type == "" && typ != "" {
		fp.Type = typ
		fp.TypeLabel = typeLabels[typ]
		if fp.Confidence == "" {
			fp.Confidence = "по DHCP"
		}
	}
	if fp.OS == "" && os != "" {
		fp.OS = os
	}
	fp.Why = append(fp.Why, "DHCP vendor: "+vendor)
}
