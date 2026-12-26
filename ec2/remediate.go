// Package ec2 turns one EC2 finding into the AWS CLI commands that fix it. It
// never calls AWS and never runs anything: an engineer reads the commands and
// runs them by hand.
package ec2

import (
	"context"
	"database/sql"
	"errors"
)

// Fix is the remedy for one finding.
type Fix struct {
	Instance string
	Control  string
	Summary  string   // plain sentences: the risk, and what changes
	Commands []string // run in this order
	Undo     []string // puts the old setting back
	Affects  []string // other resources this changes; none for an instance setting
	Warnings []string // what to check before running
}

// ErrNoFix means there is no safe command for this case; the error says why.
var ErrNoFix = errors.New("no safe fix")

// Remediate returns the fix for one finding: an instance ARN and a control.
func Remediate(ctx context.Context, db *sql.DB, instance, control string) (Fix, error) {
	return Fix{}, errors.New("not written yet")
}
