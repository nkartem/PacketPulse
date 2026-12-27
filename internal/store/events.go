package store

import (
	"database/sql"
	"encoding/json"
	"errors"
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
	Read  bool      `json:"read"`           // true сразу: только для журнала, колокольчик о нём не напоминает
	Done  bool      `json:"done,omitempty"` // владелец разобрался: на главном экране не показываем
	MAC   string    `json:"mac,omitempty"`  // о каком устройстве сети событие

	// Подробности для окна события. В списках их нет: отдаёт только Event.
	Details *EventDetails `json:"details,omitempty"`

	Danger bool `json:"-"` // опасно: показать уведомление, даже если устройство доверенное
}

// EventDetails: что было известно в момент события. Позже этого уже не узнать:
// программа закроется, а адрес перейдёт к другому устройству.
type EventDetails struct {
	App   string     `json:"app,omitempty"`
	PIDs  []int      `json:"pids,omitempty"`
	Path  string     `json:"path,omitempty"` // файл программы
	Addr  string     `json:"addr,omitempty"` // с кем соединение
	Host  string     `json:"host,omitempty"`
	MAC   string     `json:"mac,omitempty"` // у кого был адрес Addr, если он из локальной сети
	Port  string     `json:"port,omitempty"`
	Ports []string   `json:"ports,omitempty"` // «23» это TCP, «161/udp» это UDP
	Hosts []string   `json:"hosts,omitempty"` // разные адреса на одном порту
	Page  string     `json:"page,omitempty"`  // страница из запроса HTTP
	File  string     `json:"file,omitempty"`  // запись автозапуска
	Bytes uint64     `json:"bytes,omitempty"` // отправлено
	Usual uint64     `json:"usual,omitempty"` // сколько обычно
	Count int        `json:"count,omitempty"`
	From  *time.Time `json:"from,omitempty"` // когда началось

	// Копия PacketPulse: same — тот же код, что у агента (сказало ядро macOS),
	// other — так написано в файле, а проверить это нельзя.
	Copy string          `json:"copy,omitempty"`
	Proc json.RawMessage `json:"proc,omitempty"` // collector.ProcCard

	// Карточка Proc о том же файле, что и во время события: same, changed или
	// пусто (ядро не ответило либо событие записал прошлый агент).
	Checked string `json:"checked,omitempty"`
}

// ErrNoEvent: события с таким номером нет (например, его удалила очистка).
var ErrNoEvent = errors.New("этого события уже нет в базе")

const eventCols = `id,time,kind,title,text,read,mac,done`

func (s *Store) AddEvent(e Event) error {
	_, err := s.InsertEvent(e)
	return err
}

// InsertEvent сохраняет событие и возвращает его номер.
func (s *Store) InsertEvent(e Event) (int64, error) {
	details, err := detailsText(e.Details)
	if err != nil {
		return 0, err
	}
	res, err := s.db.Exec(`INSERT INTO events (time,kind,title,text,read,mac,details) VALUES (?,?,?,?,?,?,?)`,
		e.Time.Unix(), e.Kind, e.Title, e.Text, e.Read, e.MAC, details)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// SetEventDetails заменяет подробности события.
func (s *Store) SetEventDetails(id int64, d EventDetails) error {
	details, err := detailsText(&d)
	if err == nil {
		_, err = s.db.Exec(`UPDATE events SET details = ? WHERE id = ?`, details, id)
	}
	return err
}

func detailsText(d *EventDetails) (string, error) {
	if d == nil {
		return "", nil
	}
	b, err := json.Marshal(d)
	return string(b), err
}

// Event возвращает одно событие с подробностями.
func (s *Store) Event(id int64) (Event, error) {
	res, err := scanEvents(s.db.Query(`SELECT `+eventCols+` FROM events WHERE id = ?`, id))
	if err != nil {
		return Event{}, err
	}
	if len(res) == 0 {
		return Event{}, ErrNoEvent
	}
	e := res[0]
	var details string
	if err := s.db.QueryRow(`SELECT details FROM events WHERE id = ?`, id).Scan(&details); err != nil {
		return e, err
	}
	if details != "" {
		e.Details = &EventDetails{}
		err = json.Unmarshal([]byte(details), e.Details)
	}
	return e, err
}

// EventLink: соединения из журнала с одним адресом и портом, сложенные вместе.
type EventLink struct {
	Addr  string    `json:"addr"`
	Port  string    `json:"port"`
	Site  string    `json:"site,omitempty"`
	Host  string    `json:"host,omitempty"` // обратный DNS, заполняет сервер
	Count int       `json:"count"`
	Rx    uint64    `json:"rx"`
	Tx    uint64    `json:"tx"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// EventLinks ищет в журнале соединения программы app, которые были открыты
// между from и to. addr пустой: с любым адресом. Больше всего отправившие первые.
func (s *Store) EventLinks(app, addr string, from, to time.Time, limit int) ([]EventLink, error) {
	rows, err := s.db.Query(`SELECT raddr, rport, max(site), count(*), sum(rx), sum(tx), min(first), max(last) FROM conns
		WHERE app = ? AND last >= ? AND first <= ? AND (? = '' OR raddr = ? OR substr(raddr, 1, length(?) + 1) = ? || '%')
		GROUP BY raddr, rport ORDER BY sum(tx) DESC, CAST(rport AS INTEGER) LIMIT ?`,
		app, from.Unix(), to.Unix(), addr, addr, addr, addr, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := []EventLink{}
	for rows.Next() {
		var l EventLink
		var first, last int64
		if err := rows.Scan(&l.Addr, &l.Port, &l.Site, &l.Count, &l.Rx, &l.Tx, &first, &last); err != nil {
			return nil, err
		}
		l.First, l.Last = time.Unix(first, 0), time.Unix(last, 0)
		res = append(res, l)
	}
	return res, rows.Err()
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
		if err := rows.Scan(&e.ID, &at, &e.Kind, &e.Title, &e.Text, &e.Read, &e.MAC, &e.Done); err != nil {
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

// MarkDone запоминает, что с этими событиями владелец разобрался.
func (s *Store) MarkDone(ids []int64) error {
	return s.tx(func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, err := tx.Exec(`UPDATE events SET done = 1, read = 1 WHERE id = ?`, id); err != nil {
				return err
			}
		}
		return nil
	})
}
