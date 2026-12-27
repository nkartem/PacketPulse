//go:build !darwin && !linux

package collector

import "context"

// Processes пока есть только на macOS.
func (c *Collector) Processes(context.Context, []int) ([]ProcCard, error) {
	return nil, ErrNotSupported
}

func fileCard(context.Context, string) (ProcCard, bool) { return ProcCard{}, false }

// sameCode: отпечаток кода процесса пока узнаём только на macOS.
func sameCode(int) bool { return false }

// pidPath: файл процесса пока узнаём только на macOS.
func pidPath(int) string { return "" }
