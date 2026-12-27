// Package iam turns Stave's IAM escalation findings into the AWS CLI commands
// that close them. It never calls AWS and never runs anything: an engineer
// reads the commands and runs them by hand.
//
// Transform says which statement opened the path, and how. choose.sql picks the
// change to make and writes it down in the tables of plan.sql. write.sql turns
// those into commands and words, with the text in catalog.sql.
package iam

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/sufield/stave/pkg/stave"
	tiam "github.com/sufield/transform/iam"
)

var (
	//go:embed catalog.sql
	catalogSQL string
	//go:embed plan.sql
	planSQL string
	//go:embed choose.sql
	chooseSQL string
	//go:embed write.sql
	writeSQL string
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
	return remediate(ctx, db, findings, snap.CapturedAt, grants, snap.Document)
}

// remediate is Remediate with transform's evidence for every finding given, and
// document to get a policy the evidence names.
func remediate(ctx context.Context, db *sql.DB, findings []stave.Finding, capturedAt string, grants []tiam.ControlGrant, document func(string) (json.RawMessage, bool)) ([]Fix, error) {
	paths, err := tiam.Paths()
	if err != nil {
		return nil, err
	}
	pathsJSON, err := json.Marshal(paths)
	if err != nil {
		return nil, err
	}
	conn, err := db.Conn(ctx) // TEMP tables belong to one connection
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	fixes := make([]Fix, len(findings))
	for i, f := range findings {
		if fixes[i], err = answer(ctx, conn, string(f.AssetID), string(f.ControlID), capturedAt, grants, string(pathsJSON), document); err != nil {
			return nil, fmt.Errorf("finding %s %s: %w", f.AssetID, f.ControlID, err)
		}
	}
	return fixes, nil
}

// unfit says why a grant doesn't fit the snapshot, as a reason in catalog.sql
// and its arguments, or nil if it fits. It only compares: it doesn't interpret the policy.
func unfit(g tiam.Grant, doc json.RawMessage, found bool) ([]string, error) {
	if !found {
		return []string{"no policy", g.Policy}, nil
	}
	var policy map[string]json.RawMessage
	if err := json.Unmarshal(doc, &policy); err != nil {
		return nil, fmt.Errorf("policy %s: %w", g.Policy, err)
	}
	list := []json.RawMessage{policy["Statement"]}
	if !bytes.HasPrefix(list[0], []byte("{")) { // else a single statement, not in a list
		if err := json.Unmarshal(list[0], &list); err != nil {
			return nil, fmt.Errorf("policy %s: Statement: %w", g.Policy, err)
		}
	}
	if g.StatementIndex < 0 || g.StatementIndex >= len(list) {
		return []string{"no statement", g.Policy, fmt.Sprintf("#%d", g.StatementIndex)}, nil
	}
	if !slices.Contains([]string{"named", "wildcard", "not_action"}, g.Match) {
		return []string{"unknown match", g.Policy, g.Action, g.Match}, nil
	}
	return nil, nil
}

// answer runs the steps for one finding: get the evidence, choose, write.
func answer(ctx context.Context, conn *sql.Conn, principal, control, capturedAt string, grants []tiam.ControlGrant, paths string, document func(string) (json.RawMessage, bool)) (Fix, error) {
	type proof struct { // a grant as choose.sql reads it
		tiam.Grant
		Position int    `json:"position"`
		Match    string `json:"match"`
		Document string `json:"document"` // a string, so that it stays as captured
	}
	evidence := []proof{}
	choose, chooseArgs := chooseSQL, []any(nil)
	for _, g := range grants {
		if g.AssetID != principal || g.Control != control {
			continue
		}
		doc, found := document(g.Policy)
		evidence = append(evidence, proof{g.Grant, g.StatementIndex, g.Match, string(doc)})
		reason, err := unfit(g.Grant, doc, found)
		if err != nil {
			return Fix{}, err
		}
		if reason != nil { // nothing to choose from
			args, _ := json.Marshal(reason[1:]) // strings always marshal
			choose, chooseArgs = `INSERT INTO no_fix VALUES (?, ?)`, []any{reason[0], string(args)}
			break
		}
	}
	evidenceJSON, err := json.Marshal(evidence)
	if err != nil {
		return Fix{}, err
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return Fix{}, err
	}
	defer tx.Rollback() // always: this is what removes the TEMP tables and views
	for _, step := range []struct {
		name, sql string
		args      []any
	}{
		{"finding", `CREATE TEMP TABLE finding AS SELECT ? AS principal, ? AS control, ? AS captured_at`, []any{principal, control, capturedAt}},
		{"evidence", `CREATE TEMP TABLE evidence AS SELECT key AS n, value AS body FROM json_each(?)`, []any{string(evidenceJSON)}},
		{"path", `CREATE TEMP TABLE path AS SELECT key AS n, value AS body FROM json_each(?)`, []any{paths}},
		{"plan.sql", planSQL, nil},
		{"choose.sql", choose, chooseArgs},
		{"catalog.sql", catalogSQL, nil},
		{"write.sql", writeSQL, nil},
	} {
		if _, err := tx.ExecContext(ctx, step.sql, step.args...); err != nil {
			return Fix{}, fmt.Errorf("%s: %w", step.name, err)
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT kind, text, command FROM answer`)
	if err != nil {
		return Fix{}, err
	}
	defer rows.Close()
	fix := Fix{Principal: principal, Control: control}
	one := map[string]*string{"no fix": &fix.NoFix, "problem": &fix.Problem, "why": &fix.Why, "details": &fix.Details}
	many := map[string]*[]string{"command": &fix.Commands, "undo": &fix.Undo, "affects": &fix.Affects, "note": &fix.Notes}
	for rows.Next() {
		var kind, text, command string
		if err := rows.Scan(&kind, &text, &command); err != nil {
			return Fix{}, err
		}
		switch {
		case kind == "error":
			return Fix{}, errors.New(text)
		case kind == "before":
			fix.Before = append(fix.Before, Step{Text: text, Command: command})
		case one[kind] != nil:
			*one[kind] = text
		default:
			*many[kind] = append(*many[kind], text)
		}
	}
	return fix, rows.Err()
}
