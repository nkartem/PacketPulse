package collector

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Проверка пароля по базе утечек Have I Been Pwned. Пароль и его хеш остаются
// на странице: агент получает только первые 5 знаков SHA-1 из 40 и отдаёт все
// хеши, которые так начинаются. Сравнивает их страница. Префикс не пишем ни в
// журнал, ни в базу, ни в текст ошибок.

const maxPwnedBody = 4 << 20

var (
	pwnedURL  = "https://api.pwnedpasswords.com/range/"
	pwnedHTTP = &http.Client{
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	rePwnedPrefix = regexp.MustCompile(`^[0-9A-F]{5}$`)
	rePwnedSuffix = regexp.MustCompile(`^[0-9A-F]{35}$`)
)

var (
	ErrPwnedPrefix = errors.New("нужны первые 5 знаков SHA-1")
	errPwned       = errors.New("база утечек не ответила, попробуйте позже")
	errPwnedBusy   = errors.New("база утечек просит подождать, попробуйте через минуту")
)

// PwnedRange возвращает окончания хешей с этим началом и сколько раз пароль
// встретился в утечках.
func PwnedRange(ctx context.Context, prefix string) (map[string]int, error) {
	if !rePwnedPrefix.MatchString(prefix) {
		return nil, ErrPwnedPrefix
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pwnedURL+prefix, nil)
	if err != nil {
		return nil, errPwned
	}
	req.Header.Set("User-Agent", "PacketPulse")
	// Лишние строки с нулём: по размеру ответа не угадать, что искали.
	req.Header.Set("Add-Padding", "true")
	resp, err := pwnedHTTP.Do(req)
	if err != nil {
		return nil, errPwned // в err есть адрес вместе с префиксом
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests:
		return nil, errPwnedBusy
	default:
		return nil, errPwned
	}
	res, valid := map[string]int{}, 0
	body := &io.LimitedReader{R: resp.Body, N: maxPwnedBody}
	sc := bufio.NewScanner(body)
	for sc.Scan() {
		suffix, count, _ := strings.Cut(strings.TrimSpace(sc.Text()), ":")
		n, err := strconv.Atoi(count)
		if err != nil || !rePwnedSuffix.MatchString(suffix) {
			continue
		}
		if valid++; n > 0 {
			res[suffix] = n
		}
	}
	// Обрезанный или чужой ответ нельзя выдать за «в утечках нет».
	if sc.Err() != nil || body.N <= 0 || valid == 0 {
		return nil, errPwned
	}
	return res, nil
}
