//go:build !darwin

package collector

import "context"

const autostartSupported = false

// Processes пока есть только на macOS.
func (c *Collector) Processes(context.Context, []int) ([]ProcCard, error) {
	return nil, ErrNotSupported
}

// Autostart пока есть только на macOS.
func (c *Collector) Autostart(context.Context) AutostartInfo {
	return AutostartInfo{Items: []AutostartItem{}, Failed: []string{}}
}

func readAutostart(context.Context) ([]AutostartItem, []string) { return nil, nil }

func fileCard(context.Context, string) (ProcCard, bool) { return ProcCard{}, false }

// sameCode: отпечаток кода процесса пока узнаём только на macOS.
func sameCode(int) bool { return false }

// pidPath: файл процесса пока узнаём только на macOS.
func pidPath(int) string { return "" }
