// Package iam turns one IAM escalation finding into the AWS CLI commands
// that close it. It never calls AWS and never runs anything: an engineer
// reads the commands and runs them by hand.
//
// The decisions are SQL views in rules.sql; the text and command templates
// are tables in catalog.sql.
package iam

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"

	tiam "github.com/sufield/transform/iam"
)

var (
	//go:embed catalog.sql
	catalogSQL string
	//go:embed rules.sql
	rulesSQL string
)

// Fix is the remedy for one finding.
type Fix struct {
	Principal string
	Control   string
	Summary   string   // one plain sentence: what changes
	Commands  []string // run in this order
	Undo      []string // puts the old access back
	Affects   []string // other users, roles and groups this changes
	Warnings  []string // what to check before running
}

// ErrNoFix means there is no safe command for this case; the error says why.
var ErrNoFix = errors.New("no safe fix")

// Remediate returns the fix for one finding: a principal and a control.
// grants are transform's evidence for that finding.
//
// It never writes to the snapshot, which may be opened read-only (mode=ro).
// It does need TEMP tables, so PRAGMA query_only must be off, and SQLite 3.44
// or later.
func Remediate(ctx context.Context, db *sql.DB, grants []tiam.ControlGrant) (Fix, error) {
	var fix Fix
	for i, g := range grants {
		if i == 0 {
			fix.Principal, fix.Control = g.AssetID, g.Control
		} else if g.AssetID != fix.Principal || g.Control != fix.Control {
			return Fix{}, fmt.Errorf("grants are for more than one finding: %s %s and %s %s", fix.Principal, fix.Control, g.AssetID, g.Control)
		}
	}
	meta, err := tiam.CheckSchema(ctx, db)
	if err != nil {
		return Fix{}, err
	}
	paths, err := tiam.Paths()
	if err != nil {
		return Fix{}, err
	}
	pathsJSON, err := json.Marshal(paths)
	if err != nil {
		return Fix{}, err
	}
	grantsJSON, err := json.Marshal(grants)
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
	if _, err := tx.ExecContext(ctx, `INSERT INTO input VALUES (?, ?, ?, ?, ?)`,
		fix.Principal, fix.Control, meta.CapturedAt, string(grantsJSON), string(pathsJSON)); err != nil {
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
	for rows.Next() {
		var kind, text string
		if err := rows.Scan(&kind, &text); err != nil {
			return Fix{}, err
		}
		switch kind {
		case "no fix":
			return Fix{}, fmt.Errorf("%w: %s", ErrNoFix, text)
		case "error":
			return Fix{}, errors.New(text)
		case "summary":
			fix.Summary = text
		case "command":
			fix.Commands = append(fix.Commands, text)
		case "undo":
			fix.Undo = append(fix.Undo, text)
		case "affects":
			fix.Affects = append(fix.Affects, text)
		case "warning":
			fix.Warnings = append(fix.Warnings, text)
		}
	}
	if err := rows.Err(); err != nil {
		return Fix{}, err
	}
	return fix, nil
}
