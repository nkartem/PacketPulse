//go:build !darwin

package collector

const packetsSupported = false

// StartCapture: на Linux и Windows захват пока не реализован.
func StartCapture() {}

func Packets(q PacketQuery) PacketsResult {
	return PacketsResult{Supported: false, Error: "захват пакетов пока доступен только на macOS", Packets: []PacketInfo{}}
}

func captureEnabled() bool { return false }
