//go:build !darwin

package collector

import (
	"io"
	"time"

	"github.com/nkartem/PacketPulse/internal/wire"
)

const packetsSupported = false

// StartCapture: на Linux и Windows захват пока не реализован.
func StartCapture() {}

func Packets(q PacketQuery) PacketsResult {
	return PacketsResult{Supported: false, Error: "захват пакетов пока доступен только на macOS", Packets: []PacketInfo{}}
}

func noteOwners(now time.Time, conns []Connection) {}

func AppPackets(app string) AppPacketsResult {
	return AppPacketsResult{Error: "захват пакетов пока доступен только на macOS", Conns: []AppConn{}, Packets: []AppPacket{}}
}

func captureEnabled() bool { return false }

func ExportPackets(w io.Writer, q *PacketQuery) error { return ErrNoCapture }

func siteName(proto, laddr, lport, raddr, rport string) (string, string) { return "", "" }

func takeFinishedFlows(now time.Time) []shortFlow { return nil }

func RawFrames() ([]*wire.Frame, error) { return nil, ErrNoCapture }

func takeHTTPAttacks() attackQueue { return attackQueue{} }
