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

// Step is one check to do before running the commands.
type Step struct {
	Text    string // what to check, and what result means go
	Command string // the command that checks it, "" if there is none
}

// Fix is the remedy for one finding. Only Instance, Control and Details hold
// ARNs or control IDs.
type Fix struct {
	Instance string
	Control  string
	Problem  string   // what is wrong, at most 60 characters
	Why      string   // why it matters, at most 120 characters
	Role     string   // short name of the instance profile, "" if none
	Before   []Step   // checks to do first, in order
	Commands []string // run in this order
	Undo     []string // puts the old setting back
	Affects  []string // other resources this changes; none so far
	Notes    []string // good to know, at most 80 characters each
	Details  string   // the full explanation, in paragraphs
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
	rows, err := tx.QueryContext(ctx, `SELECT kind, text, command FROM answer`)
	if err != nil {
		return Fix{}, err
	}
	defer rows.Close()
	fix := Fix{Instance: instance, Control: control}
	var noFix *NoFixError
	for rows.Next() {
		var kind, text, command string
		if err := rows.Scan(&kind, &text, &command); err != nil {
			return Fix{}, err
		}
		switch kind {
		case "no fix":
			noFix = &NoFixError{Text: text}
		case "problem":
			fix.Problem = text
		case "why":
			fix.Why = text
		case "role":
			fix.Role = text
		case "before":
			fix.Before = append(fix.Before, Step{Text: text, Command: command})
		case "command":
			fix.Commands = append(fix.Commands, text)
		case "undo":
			fix.Undo = append(fix.Undo, text)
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
