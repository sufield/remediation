// Package iam turns one IAM escalation finding into the AWS CLI commands
// that close it. It never calls AWS and never runs anything.
package iam

import (
	"context"
	"database/sql"
	"errors"

	tiam "github.com/sufield/transform/iam"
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
func Remediate(ctx context.Context, db *sql.DB, grants []tiam.ControlGrant) (Fix, error) {
	return Fix{}, errors.New("not written")
}
