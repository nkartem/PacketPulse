//go:build !darwin

package collector

// Share пока умеет только macOS.
func (c *Collector) Share() ShareInfo {
	return ShareInfo{Over: []string{}, Clients: []ShareClient{}, Error: "пока доступно только на macOS"}
}
