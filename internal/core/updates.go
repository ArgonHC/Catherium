package core

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/ArgonHC/Catherium/internal/pkgmgr"
)

// UpdateStatus is the result of the last package update check of a system.
type UpdateStatus struct {
	SystemID string
	Checked  time.Time
	Manager  string
	Packages []pkgmgr.Package
	Total    int
	Security int
	Reboot   bool
	Wrapper  int // version of catherium-pkg on the system
	Error    string
}

// Outdated reports whether the system runs an older catherium-pkg.
func (u UpdateStatus) Outdated() bool { return u.Wrapper > 0 && u.Wrapper < pkgmgr.Version }

// NotEnabled reports whether the wrapper is missing on the system.
func (u UpdateStatus) NotEnabled() bool { return u.Error == pkgmgr.ErrNotEnabled.Error() }

// Unsupported reports whether the system has no supported package manager.
func (u UpdateStatus) Unsupported() bool { return u.Error == pkgmgr.ErrUnsupported.Error() }

// SaveUpdateReport stores a successful check.
func (c *Core) SaveUpdateReport(systemID string, r pkgmgr.Report, now time.Time) error {
	pk, err := json.Marshal(r.Packages)
	if err != nil {
		return err
	}
	if r.Packages == nil {
		pk = []byte("[]")
	}
	_, err = c.DB.Exec(`INSERT INTO updates(system_id, checked, manager, packages, total, security, reboot, wrapper, error) VALUES(?,?,?,?,?,?,?,?,'')
		ON CONFLICT(system_id) DO UPDATE SET checked = excluded.checked, manager = excluded.manager, packages = excluded.packages,
		total = excluded.total, security = excluded.security, reboot = excluded.reboot, wrapper = excluded.wrapper, error = ''`,
		systemID, now.Unix(), r.Manager, string(pk), len(r.Packages), r.Security(), r.Reboot, r.Version)
	return err
}

// SaveUpdateError records a failed check and keeps the last package list.
func (c *Core) SaveUpdateError(systemID string, checkErr error, now time.Time) error {
	msg := clipStr(checkErr.Error(), 2000)
	_, err := c.DB.Exec(`INSERT INTO updates(system_id, checked, error) VALUES(?,?,?)
		ON CONFLICT(system_id) DO UPDATE SET checked = excluded.checked, error = excluded.error`, systemID, now.Unix(), msg)
	return err
}

// SetRebootRequired updates the reboot flag after an upgrade or reboot.
func (c *Core) SetRebootRequired(systemID string, reboot bool) error {
	_, err := c.DB.Exec(`UPDATE updates SET reboot = ? WHERE system_id = ?`, reboot, systemID)
	return err
}

func scanUpdate(row interface{ Scan(...any) error }) (UpdateStatus, error) {
	var u UpdateStatus
	var checked int64
	var pk string
	if err := row.Scan(&u.SystemID, &checked, &u.Manager, &pk, &u.Total, &u.Security, &u.Reboot, &u.Wrapper, &u.Error); err != nil {
		return u, err
	}
	u.Checked = unixOrZero(checked)
	json.Unmarshal([]byte(pk), &u.Packages)
	return u, nil
}

const updateCols = `system_id, checked, manager, packages, total, security, reboot, wrapper, error`

// UpdateStatusOf returns the status of one system (ok false: never checked).
func (c *Core) UpdateStatusOf(systemID string) (UpdateStatus, bool, error) {
	u, err := scanUpdate(c.DB.QueryRow(`SELECT `+updateCols+` FROM updates WHERE system_id = ?`, systemID))
	if err == sql.ErrNoRows {
		return UpdateStatus{SystemID: systemID}, false, nil
	}
	return u, err == nil, err
}

// UpdateStatuses returns the status of all checked systems.
func (c *Core) UpdateStatuses() (map[string]UpdateStatus, error) {
	rows, err := c.DB.Query(`SELECT ` + updateCols + ` FROM updates`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]UpdateStatus{}
	for rows.Next() {
		u, err := scanUpdate(rows)
		if err != nil {
			return nil, err
		}
		out[u.SystemID] = u
	}
	return out, rows.Err()
}
