// Package lambda turns Stave's findings about Lambda function URLs into the AWS
// CLI commands that fix them. It never calls AWS and never runs anything: an
// engineer reads the commands and runs them by hand.
//
// Transform says which URLs there are, and who gets in. The decisions are SQL
// views in rules.sql; the text and command templates are tables in catalog.sql.
package lambda

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/sufield/stave/pkg/stave"
	tlambda "github.com/sufield/transform/lambda"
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
// and only Function, Control and Details are filled in beside it. Only Function,
// Control and Details hold ARNs or control IDs.
type Fix struct {
	Function string
	Control  string
	NoFix    string   // what to do instead, "" if there is a fix
	Problem  string   // what is wrong, at most 60 characters
	Why      string   // why it matters, at most 120 characters
	Before   []Step   // checks to do first, in order
	Commands []string // run in this order, one for each URL
	Undo     []string // puts the old settings back, one for each URL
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
	snap, err := tlambda.Transform(ctx, db, tlambda.Options{}) // runs CheckSchema too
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
	if _, err := tx.ExecContext(ctx, `INSERT INTO input VALUES ('', '', '[]', ?)`, snap.CapturedAt); err != nil {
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
func answer(ctx context.Context, tx *sql.Tx, snap *tlambda.Snapshot, function, control string) (Fix, error) {
	urls, err := json.Marshal(snap.URLs(function))
	if err != nil {
		return Fix{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE input SET function = ?, control = ?, urls = ?`, function, control, string(urls)); err != nil {
		return Fix{}, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT kind, text FROM answer`)
	if err != nil {
		return Fix{}, err
	}
	defer rows.Close()
	fix := Fix{Function: function, Control: control}
	for rows.Next() {
		var kind, text string
		if err := rows.Scan(&kind, &text); err != nil {
			return Fix{}, err
		}
		switch kind {
		case "no fix":
			fix.NoFix = text
		case "problem":
			fix.Problem = text
		case "why":
			fix.Why = text
		case "before":
			fix.Before = append(fix.Before, Step{Text: text})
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
