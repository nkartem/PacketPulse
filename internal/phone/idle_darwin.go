//go:build darwin

package phone

import (
	"context"
	"errors"
	"os/exec"
	"regexp"
	"strconv"
	"time"
)

var (
	reIdle   = regexp.MustCompile(`"HIDIdleTime" = (\d+)`)
	reLocked = regexp.MustCompile(`"IOConsoleLocked" = (Yes|No)`)
)

// idleTime: сколько не трогали мышь и клавиатуру и заблокирован ли экран.
func idleTime(ctx context.Context) (time.Duration, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	root, err := exec.CommandContext(ctx, "/usr/sbin/ioreg", "-n", "Root", "-d", "1").Output()
	if err != nil {
		return 0, false, err
	}
	if m := reLocked.FindSubmatch(root); m != nil && string(m[1]) == "Yes" {
		return 0, true, nil
	}
	hid, err := exec.CommandContext(ctx, "/usr/sbin/ioreg", "-c", "IOHIDSystem", "-r", "-k", "HIDIdleTime", "-d", "1").Output()
	if err != nil {
		return 0, false, err
	}
	m := reIdle.FindSubmatch(hid)
	if m == nil {
		return 0, false, errors.New("ioreg не сказал, сколько Mac не трогали")
	}
	ns, err := strconv.ParseInt(string(m[1]), 10, 64)
	return time.Duration(ns), false, err
}
