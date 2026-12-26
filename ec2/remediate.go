// Package ec2 turns one EC2 finding into the AWS CLI commands that fix it. It
// never calls AWS and never runs anything: an engineer reads the commands and
// runs them by hand.
//
// The decisions are SQL views in rules.sql; the text and command templates
// are tables in catalog.sql.
package ec2

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"io"

	tec2 "github.com/sufield/transform/ec2"
)

var (
	//go:embed catalog.sql
	catalogSQL string
	//go:embed rules.sql
	rulesSQL string
)

// Fix is the remedy for one finding.
type Fix struct {
	Instance string
	Control  string
	Summary  string   // plain sentences: the risk, and what changes
	Commands []string // run in this order
	Undo     []string // puts the old setting back
	Affects  []string // other resources this changes; none so far
	Warnings []string // what to check before running
}

// ErrNoFix means there is no safe command for this case; the error says why.
var ErrNoFix = errors.New("no safe fix")

// Remediate returns the fix for one finding: an instance ARN and a control.
// A snapshot transform can't read is transform's error, not ErrNoFix.
//
// It never writes to the snapshot, which may be opened read-only (mode=ro).
// It does need TEMP tables, so PRAGMA query_only must be off, and SQLite 3.44
// or later.
func Remediate(ctx context.Context, db *sql.DB, instance, control string) (Fix, error) {
	snap, err := tec2.Transform(ctx, db, tec2.Options{}) // runs CheckSchema too
	if err != nil {
		return Fix{}, err
	}
	r, err := snap.Reader()
	if err != nil {
		return Fix{}, err
	}
	observation, err := io.ReadAll(r)
	if err != nil {
		return Fix{}, err
	}

	conn, err := db.Conn(ctx) // TEMP tables belong to one connection
	if err != nil {
		return Fix{}, err
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return Fix{}, err
	}
	defer tx.Rollback() // always: this is what removes the TEMP tables and views
	if _, err := tx.ExecContext(ctx, catalogSQL); err != nil {
		return Fix{}, fmt.Errorf("catalog.sql: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO input VALUES (?, ?, ?, ?)`,
		instance, control, snap.CapturedAt, string(observation)); err != nil {
		return Fix{}, err
	}
	if _, err := tx.ExecContext(ctx, rulesSQL); err != nil {
		return Fix{}, fmt.Errorf("rules.sql: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT kind, text FROM answer`)
	if err != nil {
		return Fix{}, err
	}
	defer rows.Close()
	fix := Fix{Instance: instance, Control: control}
	for rows.Next() {
		var kind, text string
		if err := rows.Scan(&kind, &text); err != nil {
			return Fix{}, err
		}
		switch kind {
		case "no fix":
			return Fix{}, fmt.Errorf("%w: %s", ErrNoFix, text)
		case "summary":
			fix.Summary = text
		case "command":
			fix.Commands = append(fix.Commands, text)
		case "undo":
			fix.Undo = append(fix.Undo, text)
		case "warning":
			fix.Warnings = append(fix.Warnings, text)
		}
	}
	if err := rows.Err(); err != nil {
		return Fix{}, err
	}
	return fix, nil
}
