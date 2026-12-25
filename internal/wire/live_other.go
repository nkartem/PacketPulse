//go:build !darwin

package wire

import "errors"

// LiveSupported: живой захват пока есть только на macOS.
const LiveSupported = false

var errNoLive = errors.New("живой захват пакетов пока работает только на macOS; можно открыть файл .pcap или .pcapng")

func Interfaces() ([]Iface, error)               { return nil, errNoLive }
func CheckBPF(expr string) error                 { return errNoLive }
func (s *Session) StartLive(o LiveOptions) error { return errNoLive }

func openRecord(LiveOptions, func(*Frame) error, func(error)) (recSource, error) {
	return nil, errNoLive
}
