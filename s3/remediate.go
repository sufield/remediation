// Package s3 turns Stave's findings about public S3 buckets into the AWS CLI
// commands that fix them. It never calls AWS and never runs anything: an engineer
// reads the commands and runs them by hand.
//
// Transform says what is open, and through what. The decisions are SQL views in
// rules.sql; the text and command templates are tables in catalog.sql.
package s3

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/sufield/stave/pkg/stave"
	ts3 "github.com/sufield/transform/s3"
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

// Fix is the remedy for one finding. If NoFix is set there is no safe command,
// and only Bucket, Control and Details are filled in beside it. Only Bucket,
// Control, Closes and Details hold ARNs or control IDs.
type Fix struct {
	Bucket   string
	Control  string
	NoFix    string   // what to do instead, "" if there is a fix
	Problem  string   // what is wrong, at most 60 characters
	Why      string   // why it matters, at most 120 characters
	Closes   []string // every control that Commands closes on Bucket, Control included; the Fix of each has the same Commands, so run them once
	Before   []Step   // checks to do first, in order
	Commands []string // run in this order
	Undo     []string // puts the old settings back
	Affects  []string // other resources this changes; none so far
	Notes    []string // good to know, at most 80 characters each, or longer with a command
	Details  string   // the full explanation, in paragraphs
}

// Remediate returns one Fix for each finding, in the same order. Of a finding
// it reads only AssetID and ControlID. An error means something is broken, such
// as a snapshot transform can't read; an error about one finding names it.
//
// It never writes to the snapshot, which may be opened read-only (mode=ro).
// It does need TEMP tables, so PRAGMA query_only must be off, and SQLite 3.44
// or later.
func Remediate(ctx context.Context, db *sql.DB, findings []stave.Finding) ([]Fix, error) {
	if len(findings) == 0 {
		return nil, nil
	}
	snap, err := ts3.Transform(ctx, db, ts3.Options{}) // runs CheckSchema too
	if err != nil {
		return nil, err
	}

	conn, err := db.Conn(ctx) // TEMP tables belong to one connection
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() // always: this is what removes the TEMP tables and views
	if _, err := tx.ExecContext(ctx, catalogSQL); err != nil {
		return nil, fmt.Errorf("catalog.sql: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO input VALUES ('', '', '[]', ?, ?)`, snap.CapturedAt, snap.AccountSettingsRead); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, rulesSQL); err != nil {
		return nil, fmt.Errorf("rules.sql: %w", err)
	}
	fixes := make([]Fix, len(findings))
	for i, f := range findings {
		if fixes[i], err = answer(ctx, tx, snap, string(f.AssetID), string(f.ControlID)); err != nil {
			return nil, fmt.Errorf("finding %s %s: %w", f.AssetID, f.ControlID, err)
		}
	}
	return fixes, nil
}

// answer asks the rules, already in tx, about one finding.
func answer(ctx context.Context, tx *sql.Tx, snap *ts3.Snapshot, bucket, control string) (Fix, error) {
	ways, err := json.Marshal(snap.Grants(bucket))
	if err != nil {
		return Fix{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE input SET bucket = ?, control = ?, ways = ?`, bucket, control, string(ways)); err != nil {
		return Fix{}, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT kind, text, command FROM answer`)
	if err != nil {
		return Fix{}, err
	}
	defer rows.Close()
	fix := Fix{Bucket: bucket, Control: control}
	for rows.Next() {
		var kind, text, command string
		if err := rows.Scan(&kind, &text, &command); err != nil {
			return Fix{}, err
		}
		switch kind {
		case "no fix":
			fix.NoFix = text
		case "problem":
			fix.Problem = text
		case "why":
			fix.Why = text
		case "closes":
			fix.Closes = append(fix.Closes, text)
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
	return fix, rows.Err()
}
