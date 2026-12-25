package store

import "time"

// Speed это результат одного теста скорости.
type Speed struct {
	At     time.Time `json:"at"`
	Down   float64   `json:"down"`   // приём, Мбит/с
	Up     float64   `json:"up"`     // отправка, Мбит/с
	Ping   float64   `json:"ping"`   // задержка без нагрузки, мс; 0: ответов не было
	Loaded float64   `json:"loaded"` // задержка, пока канал занят, мс; 0: ответов не было
	Auto   bool      `json:"auto"`   // запущен по расписанию
}

func (s *Store) AddSpeed(r Speed) error {
	_, err := s.db.Exec(`INSERT INTO speed (at,down,up,ping,loaded,auto) VALUES (?,?,?,?,?,?) ON CONFLICT DO NOTHING`,
		r.At.Unix(), r.Down, r.Up, r.Ping, r.Loaded, r.Auto)
	return err
}

// Speeds возвращает последние тесты, новые сверху.
func (s *Store) Speeds(limit int) ([]Speed, error) {
	rows, err := s.db.Query(`SELECT at, down, up, ping, loaded, auto FROM speed ORDER BY at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := []Speed{}
	for rows.Next() {
		var r Speed
		var at int64
		if err := rows.Scan(&at, &r.Down, &r.Up, &r.Ping, &r.Loaded, &r.Auto); err != nil {
			return nil, err
		}
		r.At = time.Unix(at, 0)
		res = append(res, r)
	}
	return res, rows.Err()
}
