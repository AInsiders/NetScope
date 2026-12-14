package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

type SavedFilter struct {
	Name   string            `json:"name"`
	Params map[string]string `json:"params"`
}

func (a *App) savedFilters() ([]SavedFilter, error) {
	result := []SavedFilter{}
	rows, err := a.db.Query("SELECT name,params FROM filters ORDER BY name COLLATE NOCASE")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		item := SavedFilter{}
		var raw []byte
		if err := rows.Scan(&item.Name, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &item.Params); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

// Save only user-editable search criteria. Pagination, the current cursor,
// API route, and the frozen cutoff of a paused table are never part of a view.
func (a *App) editFilter(action string, item SavedFilter) error {
	name := strings.TrimSpace(item.Name)
	if name == "" || utf8.RuneCountInString(name) > 48 || strings.ContainsAny(name, "\r\n\x00") {
		return errors.New("choose a filter name of 1–48 characters")
	}
	a.ops.Lock()
	defer a.ops.Unlock()
	if action == "remove" {
		_, err := a.db.Exec("DELETE FROM filters WHERE name=?", name)
		return err
	}
	if action != "save" || len(item.Params) == 0 {
		return errors.New("choose at least one filter or search term")
	}
	q := url.Values{}
	for key, value := range item.Params {
		switch key {
		case "area", "mac", "lookup", "pid", "unidentified":
			if a.desktop == nil {
				return errors.New("desktop filter unavailable")
			}
		case "image":
			if a.desktop == nil || !a.settings().Programs {
				return errors.New("application locations are unavailable")
			}
		case "q", "src", "dst", "remote", "program", "ports", "min", "max", "country", "iface", "direction", "verdict", "protocol", "origin", "severity", "review", "since", "until", "signature", "matched", "decision", "sha256":
		default:
			return errors.New("unsupported saved filter")
		}
		if len(value) > 1024 || value == "" {
			return errors.New("invalid filter value")
		}
		q.Set(key, value)
	}
	if f, err := makeFilter(q, time.Now().UnixMilli()); err != nil {
		return err
	} else if err = a.extendFilter(&f, q); err != nil {
		return err
	}
	var found string
	err := a.db.QueryRow("SELECT name FROM filters WHERE name=?", name).Scan(&found)
	if err == nil {
		return errors.New("a filter with this name already exists")
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var total int
	if err = a.db.QueryRow("SELECT COUNT(*) FROM filters").Scan(&total); err != nil {
		return err
	}
	if total >= 32 {
		return errors.New("remove a saved filter before adding another")
	}
	b, err := json.Marshal(item.Params)
	if err != nil {
		return err
	}
	_, err = a.db.Exec("INSERT INTO filters VALUES (?,?)", name, b)
	return err
}
