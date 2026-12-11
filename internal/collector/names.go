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
