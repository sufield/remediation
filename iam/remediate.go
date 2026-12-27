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

// Step is one check to do before running the commands.
type Step struct {
	Text    string // what to check, and what result means go
	Command string // the command that checks it, "" if there is none
}

// Fix is the remedy for one finding. Problem, Why, Notes and the Text of
// each Before step hold no ARNs, control IDs or policy JSON.
type Fix struct {
	Principal string
	Control   string
	Problem   string   // what the principal could do, at most 60 characters
	Why       string   // why it matters, at most 120 characters
	Before    []Step   // checks to do first, in order
	Commands  []string // run in this order
	Undo      []string // puts the old access back
	Affects   []string // other users, roles and groups this changes
	Notes     []string // good to know, at most 80 characters each
	Details   string   // the full explanation, in paragraphs
}

// ErrNoFix means there is no safe command for this case. The error is a
// *NoFixError.
var ErrNoFix = errors.New("no safe fix")

// NoFixError says why there is no fix. It matches errors.Is(err, ErrNoFix).
type NoFixError struct {
	Text    string // what to do instead: one sentence, at most 60 characters
	Details string // the full reason
}

func (e *NoFixError) Error() string { return e.Text }
func (e *NoFixError) Unwrap() error { return ErrNoFix }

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
	rows, err := tx.QueryContext(ctx, `SELECT kind, text, command FROM answer`)
	if err != nil {
		return Fix{}, err
	}
	defer rows.Close()
	var noFix *NoFixError
	for rows.Next() {
		var kind, text, command string
		if err := rows.Scan(&kind, &text, &command); err != nil {
			return Fix{}, err
		}
		switch kind {
		case "no fix":
			noFix = &NoFixError{Text: text}
		case "error":
			return Fix{}, errors.New(text)
		case "problem":
			fix.Problem = text
		case "why":
			fix.Why = text
		case "before":
			fix.Before = append(fix.Before, Step{Text: text, Command: command})
		case "command":
			fix.Commands = append(fix.Commands, text)
		case "undo":
			fix.Undo = append(fix.Undo, text)
		case "affects":
			fix.Affects = append(fix.Affects, text)
		case "note":
			fix.Notes = append(fix.Notes, text)
		case "details":
			fix.Details = text
		}
	}
	if err := rows.Err(); err != nil {
		return Fix{}, err
	}
	if noFix != nil {
		noFix.Details = fix.Details
		return Fix{}, noFix
	}
	return fix, nil
}
