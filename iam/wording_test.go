package iam

import (
	"slices"
	"strings"
	"testing"

	tiam "github.com/sufield/transform/iam"
)

// Every control in transform's catalog has plain text for the summary.
func TestEveryControlHasText(t *testing.T) {
	paths, err := tiam.Paths()
	if err != nil {
		t.Fatal(err)
	}
	db := snapshot(t)
	if _, err := db.Exec(catalogSQL); err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		controls := []string{p.Control}
		if p.Also != nil {
			controls = append(controls, p.Also.Control)
		}
		for _, c := range controls {
			var ok bool // and fits in a policy name, as rules.sql puts it in one
			if err := db.QueryRow(`SELECT could <> '' AND control NOT GLOB '*[^a-zA-Z0-9_+=,.@-]*' FROM control_text WHERE control = ?`, c).Scan(&ok); err != nil || !ok {
				t.Errorf("%s has no text, or cannot be in a policy name: %v", c, err)
			}
		}
	}
}

func TestPrivesc4Summary(t *testing.T) {
	fix := labFix(t, "privesc4-CreateAccessKey")
	want := "User privesc4-CreateAccessKey-user could create an access key for another user and act as them. This detaches privesc4-CreateAccessKey, the only policy that allows it."
	if fix.Summary != want {
		t.Errorf("summary\n got %s\nwant %s", fix.Summary, want)
	}
	// the role keeps the policy
	if !slices.ContainsFunc(fix.Warnings, func(w string) bool {
		return strings.Contains(w, "role privesc4-CreateAccessKey-role") && strings.Contains(w, "keep this access") && strings.Contains(w, "own finding")
	}) {
		t.Errorf("no warning that the role keeps the policy: %q", fix.Warnings)
	}
}

// A replaced managed document names the snapshot time, the version it was
// made from, and the command that shows the current one.
func TestStaleManaged(t *testing.T) {
	fix := labFix(t, "privesc3-CreateEC2WithExistingIP")
	if !slices.ContainsFunc(fix.Warnings, func(w string) bool {
		return strings.Contains(w, "2026-12-26T") && strings.Contains(w, "version v1") &&
			strings.Contains(w, "aws iam get-policy --policy-arn "+account+"policy/privesc3-CreateEC2WithExistingInstanceProfile") &&
			strings.Contains(w, "take a new snapshot")
	}) {
		t.Errorf("no stale-snapshot warning: %q", fix.Warnings)
	}
	if !slices.ContainsFunc(fix.Warnings, func(w string) bool { return strings.Contains(w, "1 other ") }) {
		t.Errorf(`want "1 other": %q`, fix.Warnings)
	}
}

func TestStaleInline(t *testing.T) {
	db := snapshot(t, q(`UPDATE iam_user SET inline_policies = ? WHERE arn = ?`, inlineJSON("keys", keysAnd), user))
	fix := fixed(t, db, user, control)
	if !slices.ContainsFunc(fix.Warnings, func(w string) bool {
		return strings.Contains(w, "aws iam get-user-policy --user-name privesc4-CreateAccessKey-user --policy-name keys") && strings.Contains(w, "take a new snapshot")
	}) {
		t.Errorf("no stale-snapshot warning for the inline policy: %q", fix.Warnings)
	}
}
