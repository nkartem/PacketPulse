package store

import (
	"database/sql"
	"errors"
	"time"
)

// Setting читает настройку агента. Пустая строка: её ещё не задавали.
func (s *Store) Setting(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings (key,value) VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2`, key, value)
	return err
}

// DigestRef это сохранённая сводка в списке.
type DigestRef struct {
	ID int64 `json:"id"`
	At int64 `json:"at"`
}

// SaveDigest сохраняет сводку (JSON) за время, которое кончилось в at.
func (s *Store) SaveDigest(at time.Time, data []byte) error {
	_, err := s.db.Exec(`INSERT INTO digest (at,data) VALUES (?,?)`, at.Unix(), data)
	return err
}

// Digests возвращает сохранённые сводки, новые сверху.
func (s *Store) Digests() ([]DigestRef, error) {
	rows, err := s.db.Query(`SELECT id, at FROM digest ORDER BY at DESC, id DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := []DigestRef{}
	for rows.Next() {
		var d DigestRef
		if err := rows.Scan(&d.ID, &d.At); err != nil {
			return nil, err
		}
		res = append(res, d)
	}
	return res, rows.Err()
}

// Digest возвращает одну сводку. nil: такой нет.
func (s *Store) Digest(id int64) ([]byte, error) {
	var data []byte
	err := s.db.QueryRow(`SELECT data FROM digest WHERE id = ?`, id).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return data, err
}
