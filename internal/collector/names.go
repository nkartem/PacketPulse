package collector

import (
	"maps"
	"net"
)

// ParseMAC приводит MAC к виду, в котором его хранит PacketPulse.
func ParseMAC(s string) (string, bool) {
	hw, err := net.ParseMAC(normMAC(s))
	if err != nil || len(hw) != 6 {
		return "", false
	}
	return hw.String(), true
}

// SetDeviceNames задаёт все имена сразу: их читают из базы при запуске.
func (c *Collector) SetDeviceNames(names map[string]string) {
	c.namesMu.Lock()
	defer c.namesMu.Unlock()
	c.names = maps.Clone(names)
}

func (c *Collector) deviceName(mac string) string {
	c.namesMu.Lock()
	defer c.namesMu.Unlock()
	return c.names[mac]
}

// SetDeviceTypes задаёт все типы устройств сразу: их читают из базы при запуске.
func (c *Collector) SetDeviceTypes(types map[string]string) {
	c.namesMu.Lock()
	defer c.namesMu.Unlock()
	c.types = maps.Clone(types)
}

func (c *Collector) deviceType(mac string) string {
	c.namesMu.Lock()
	defer c.namesMu.Unlock()
	return c.types[mac]
}

// SetDeviceModels задаёт все модели, вписанные пользователем.
func (c *Collector) SetDeviceModels(models map[string]string) {
	c.namesMu.Lock()
	defer c.namesMu.Unlock()
	c.models = maps.Clone(models)
}

func (c *Collector) deviceModel(mac string) string {
	c.namesMu.Lock()
	defer c.namesMu.Unlock()
	return c.models[mac]
}

// SetDeviceMarks задаёт все пометки устройств сразу.
func (c *Collector) SetDeviceMarks(marks map[string]string) {
	c.namesMu.Lock()
	defer c.namesMu.Unlock()
	c.marks = maps.Clone(marks)
}

func (c *Collector) deviceMark(mac string) string {
	c.namesMu.Lock()
	defer c.namesMu.Unlock()
	return c.marks[mac]
}

// ValidDeviceModel: по такой модели можно искать в базе (или пустая: сброс).
func ValidDeviceModel(m string) bool { return m == "" || modelQueries(m) != nil }

// deviceTypeKeys — типы, которые можно задать вручную (ключ -> русское название).
// Пустой ключ означает «сбросить ручной тип».
var deviceTypeKeys = []string{"phone", "computer", "tv", "speaker", "printer", "camera", "nas", "router", "iot"}

// ValidDeviceType проверяет, что тип известен (или пустой — сброс).
func ValidDeviceType(typ string) bool {
	if typ == "" {
		return true
	}
	for _, k := range deviceTypeKeys {
		if k == typ {
			return true
		}
	}
	return false
}
