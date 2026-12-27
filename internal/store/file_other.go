//go:build !darwin && !linux

package store

import "errors"

func prepareFor(string, int, int) error {
	return errors.New("sudo здесь не поддерживается")
}
