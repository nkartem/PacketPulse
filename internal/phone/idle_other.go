//go:build !darwin

package phone

import (
	"context"
	"errors"
	"time"
)

func idleTime(context.Context) (time.Duration, bool, error) {
	return 0, false, errors.New("пока только macOS")
}
