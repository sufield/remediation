// Package iam turns Stave's IAM escalation findings into the AWS CLI commands
// that close them. It never calls AWS and never runs anything: an engineer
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

	"github.com/sufield/stave/pkg/stave"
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

// Fix is the remedy for one finding. If NoFix is set there is no safe command,
// and only Principal, Control and Details are filled in beside it. Problem, Why, Notes and the Text of
// each Before step hold no ARNs, control IDs or policy JSON.
type Fix struct {
	Principal string
	Control   string
	NoFix     string   // what to do instead, "" if there is a fix
	Problem   string   // what the principal could do, at most 60 characters
	Why       string   // why it matters, at most 120 characters
	Before    []Step   // checks to do first, in order
	Commands  []string // run in this order
	Undo      []string // puts the old access back
	Affects   []string // other users, roles and groups this changes
	Notes     []string // good to know, at most 80 characters each
	Details   string   // the full explanation, in paragraphs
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
	snap, err := tiam.Transform(ctx, db, tiam.Options{}) // runs CheckSchema too
	if err != nil {
		return nil, err
	}
	grants, err := snap.Grants()
	if err != nil {
		return nil, err
	}
	return remediate(ctx, db, findings, snap.CapturedAt, grants)
}

// remediate is Remediate with transform's evidence for every finding given.
func remediate(ctx context.Context, db *sql.DB, findings []stave.Finding, capturedAt string, grants []tiam.ControlGrant) ([]Fix, error) {
	paths, err := tiam.Paths()
	if err != nil {
		return nil, err
	}
	pathsJSON, err := json.Marshal(paths)
	if err != nil {
		return nil, err
	}
	type key struct{ principal, control string }
	evidence := map[key][]tiam.ControlGrant{}
	for _, g := range grants {
		k := key{g.AssetID, g.Control}
		evidence[k] = append(evidence[k], g)
	}

	conn, err := db.Conn(ctx) // TEMP tables belong to one connection
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	fixes := make([]Fix, len(findings))
	for i, f := range findings {
		k := key{string(f.AssetID), string(f.ControlID)}
		grantsJSON, err := json.Marshal(evidence[k])
		if err == nil {
			fixes[i], err = answer(ctx, conn, k.principal, k.control, capturedAt, string(grantsJSON), string(pathsJSON))
		}
		if err != nil {
			return nil, fmt.Errorf("finding %s %s: %w", k.principal, k.control, err)
		}
	}
	return fixes, nil
}

// answer runs the rules for one finding.
func answer(ctx context.Context, conn *sql.Conn, principal, control, capturedAt, grants, paths string) (Fix, error) {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return Fix{}, err
	}
	defer tx.Rollback() // always: this is what removes the TEMP tables and views
	if _, err := tx.ExecContext(ctx, catalogSQL); err != nil {
		return Fix{}, fmt.Errorf("catalog.sql: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO input VALUES (?, ?, ?, ?, ?)`, principal, control, capturedAt, grants, paths); err != nil {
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
	fix := Fix{Principal: principal, Control: control}
	for rows.Next() {
		var kind, text, command string
		if err := rows.Scan(&kind, &text, &command); err != nil {
			return Fix{}, err
		}
		switch kind {
		case "no fix":
			fix.NoFix = text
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
	return fix, rows.Err()
}
