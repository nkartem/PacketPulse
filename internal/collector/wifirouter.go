package collector

import (
	"cmp"
	"slices"
	"time"
)

// Роутер на вкладке «Wi-Fi»: модель, прошивка и известные уязвимости. Берём
// итоги последней проверки устройства, новых запросов в сеть не делаем.

const (
	costRouterBad  = 45
	costRouterWarn = 16
	routerFresh    = 30 * 24 * time.Hour // старше: за это время нашли новые дыры
)

// WiFiRouter это ответ странице.
type WiFiRouter struct {
	IP           string     `json:"ip,omitempty"`
	Vendor       string     `json:"vendor,omitempty"`
	Model        string     `json:"model,omitempty"`
	Manual       bool       `json:"manual,omitempty"` // модель вписал владелец
	Firmware     string     `json:"firmware,omitempty"`
	FirmwareDate string     `json:"firmwareDate,omitempty"`
	OS           string     `json:"os,omitempty"`
	Programs     []string   `json:"programs,omitempty"` // что сверили с базой
	VulnsAt      *time.Time `json:"vulnsAt,omitempty"`
	Fixes        []Fix      `json:"fixes"` // опасные уязвимости, по делу на программу
	Item         WiFiItem   `json:"item"`  // пункт общей оценки
}

// WiFiRouter рассказывает о роутере, через который Mac выходит в сеть.
func (c *Collector) WiFiRouter() WiFiRouter {
	for _, d := range c.LAN().Devices {
		if d.IsRouter && !d.IsSelf {
			return wifiRouter(d, c.deviceCheck(d), time.Now())
		}
	}
	return wifiRouter(Device{}, nil, time.Now())
}

func wifiRouter(d Device, r *DevCheck, now time.Time) WiFiRouter {
	res := WiFiRouter{IP: d.IP, Vendor: d.Vendor, Model: d.CustomModel, Manual: d.CustomModel != "", Fixes: []Fix{}}
	if d.FP != nil {
		res.Model, res.OS = cmp.Or(res.Model, d.FP.Model), d.FP.OS
	}
	if r == nil {
		r = &DevCheck{}
	}
	if a := r.About; a != nil {
		res.Model, res.OS = cmp.Or(res.Model, a.Model), cmp.Or(a.OS, res.OS)
		res.Firmware, res.FirmwareDate = a.Firmware, a.FirmwareDate
	}
	if r.Vulns != nil {
		res.VulnsAt = &r.Vulns.At
		for _, c := range r.Vulns.Checked {
			if !c.Similar {
				res.Programs = append(res.Programs, c.Name)
			}
		}
		res.Fixes = append(res.Fixes, vulnFixes(d, r)...)
	}
	res.Item = routerItem(d, r.Vulns, res)
	if v := r.Vulns; v != nil && !res.Item.Unknown && res.Item.Cost == 0 && now.Sub(v.At) > routerFresh {
		res.Item = WiFiItem{Level: "info", Unknown: true, Text: "Последняя проверка была больше месяца назад. Откройте роутер и нажмите «Проверить уязвимости»."}
	}
	res.Item.Title = "Уязвимости роутера"
	return res
}

func routerItem(d Device, v *VulnScan, r WiFiRouter) WiFiItem {
	unknown := func(text string) WiFiItem { return WiFiItem{Level: "info", Text: text, Unknown: true} }
	// Сборка Linux получает исправления без смены версии: уверенности тут нет.
	sure := slices.ContainsFunc(r.Fixes, func(f Fix) bool { return f.Level == "bad" && !f.Distro })
	switch {
	case d.IP == "":
		return unknown("Роутер в списке устройств сети пока не найден.")
	case sure:
		return WiFiItem{Level: "bad", Cost: costRouterBad, Text: "В базе есть опасные уязвимости для версий программ, которые назвал роутер. Обновите его прошивку."}
	case len(r.Fixes) > 0:
		return WiFiItem{Level: "warn", Cost: costRouterWarn, Text: "В базе есть опасные уязвимости, которые могут относиться к вашему роутеру. Проверьте, нет ли для него новой прошивки."}
	case v == nil:
		return unknown("Роутер ещё не проверяли. Откройте его и нажмите «Проверить уязвимости».")
	case v.Error != "":
		return unknown("Прошлая проверка роутера не дошла до конца. Откройте его и нажмите «Проверить уязвимости».")
	case len(r.Programs) == 0:
		return unknown("Роутер не назвал ни точной модели, ни версий программ, сверять с базой нечего. Модель с наклейки можно вписать в окне роутера.")
	}
	return WiFiItem{Level: "ok", Text: "Опасных записей о модели и программах роутера в базе нет. Это не гарантия: о части дыр ещё никто не знает."}
}
