package wire

import "errors"

func errNoLiveForTest() error {
	if LiveSupported {
		return errors.New("")
	}
	return CheckBPF("x")
}
