//go:build !darwin

package collector

import "context"

const autostartSupported = false

// Autostart пока есть только на macOS.
func (c *Collector) Autostart(context.Context) AutostartInfo {
	return AutostartInfo{Items: []AutostartItem{}, Failed: []string{}}
}

func readAutostart(context.Context) ([]AutostartItem, []string) { return nil, nil }
