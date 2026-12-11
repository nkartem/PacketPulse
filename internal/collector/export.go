package collector

import "errors"

var (
	ErrNoPackets = errors.New("пакетов пока нет: они появятся, когда программа что-то отправит или получит")
	ErrNoCapture = errors.New("чтобы сохранить пакеты, запустите агента с правами администратора: make agent-sudo")
)
