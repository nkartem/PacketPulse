package store

import "database/sql"

// Пометки устройств, которые ставит владелец. Без пометки устройство обычное.
const (
	MarkTrusted = "trusted" // своё: о нём сообщаем тихо, только в колокольчик
	MarkBlocked = "blocked" // нежелательное: сообщаем каждый раз, когда оно появляется
)

// ValidMark: такую пометку можно поставить (пустая снимает прежнюю).
func ValidMark(m string) bool { return m == "" || m == MarkTrusted || m == MarkBlocked }

// SetDeviceMark ставит пометку, пустая удаляет запись.
func (s *Store) SetDeviceMark(mac, mark string) error {
	if mark == "" {
		_, err := s.db.Exec(`DELETE FROM devmark WHERE mac = ?`, mac)
		return err
	}
	_, err := s.db.Exec(`INSERT INTO devmark VALUES (?,?) ON CONFLICT DO UPDATE SET mark = excluded.mark`, mac, mark)
	return err
}

// TrustDevices отмечает доверенными те из устройств, у которых пометки ещё
// нет, и возвращает, сколько отметил.
func (s *Store) TrustDevices(macs []string) (int, error) {
	n := 0
	err := s.tx(func(tx *sql.Tx) error {
		for _, mac := range macs {
			r, err := tx.Exec(`INSERT INTO devmark VALUES (?,?) ON CONFLICT DO NOTHING`, mac, MarkTrusted)
			if err != nil {
				return err
			}
			k, _ := r.RowsAffected()
			n += int(k)
		}
		return nil
	})
	return n, err
}

// DeviceMarks возвращает пометки: MAC -> пометка.
func (s *Store) DeviceMarks() (map[string]string, error) {
	return s.byMAC(`SELECT mac, mark FROM devmark`)
}
