package store

import (
	"database/sql"
	"time"
)

// Event это событие: запись в журнале событий и уведомление. Kind: device,
// blocked, network, port, portclosed, vuln, upload, suspicious, autostart,
// offline, online, camera, mic, stream, record, digest.
type Event struct {
	ID    int64     `json:"id"`
	Time  time.Time `json:"time"`
	Kind  string    `json:"kind"`
	Title string    `json:"title"`
	Text  string    `json:"text"`
	Read  bool      `json:"read"`          // true сразу: только для журнала, колокольчик о нём не напоминает
	MAC   string    `json:"mac,omitempty"` // о каком устройстве сети событие

	Danger bool `json:"-"` // опасно: показать уведомление, даже если устройство доверенное
}

const eventCols = `id,time,kind,title,text,read,mac`

func (s *Store) AddEvent(e Event) error {
	_, err := s.db.Exec(`INSERT INTO events (time,kind,title,text,read,mac) VALUES (?,?,?,?,?,?)`,
		e.Time.Unix(), e.Kind, e.Title, e.Text, e.Read, e.MAC)
	return err
}

func scanEvents(rows *sql.Rows, err error) ([]Event, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := []Event{}
	for rows.Next() {
		var e Event
		var at int64
		if err := rows.Scan(&e.ID, &at, &e.Kind, &e.Title, &e.Text, &e.Read, &e.MAC); err != nil {
			return nil, err
		}
		e.Time = time.Unix(at, 0)
		res = append(res, e)
	}
	return res, rows.Err()
}

// Events возвращает последние события и число непрочитанных.
func (s *Store) Events(limit int) ([]Event, int, error) {
	var unread int
	if err := s.db.QueryRow(`SELECT count(*) FROM events WHERE read = 0`).Scan(&unread); err != nil {
		return nil, 0, err
	}
	res, err := scanEvents(s.db.Query(`SELECT `+eventCols+` FROM events ORDER BY id DESC LIMIT ?`, limit))
	return res, unread, err
}

// EventLog возвращает события начиная с since и новее записи after, новые
// сверху, не больше limit.
func (s *Store) EventLog(since time.Time, after int64, limit int) ([]Event, error) {
	return scanEvents(s.db.Query(`SELECT `+eventCols+` FROM events WHERE time >= ? AND id > ? ORDER BY id DESC LIMIT ?`,
		since.Unix(), after, limit))
}

// EventsBetween возвращает события за отрезок (from, to], старые сверху.
func (s *Store) EventsBetween(from, to time.Time) ([]Event, error) {
	return scanEvents(s.db.Query(`SELECT `+eventCols+` FROM events WHERE time > ? AND time <= ? ORDER BY id`, from.Unix(), to.Unix()))
}

func (s *Store) MarkRead() error {
	_, err := s.db.Exec(`UPDATE events SET read = 1 WHERE read = 0`)
	return err
}
