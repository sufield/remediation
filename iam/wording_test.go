package iam

import (
	"database/sql"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	tiam "github.com/sufield/transform/iam"
)

// Every control in transform's catalog has text of its own, within the limits.
func TestEveryControlHasText(t *testing.T) {
	paths, err := tiam.Paths()
	if err != nil {
		t.Fatal(err)
	}
	db := snapshot(t)
	if _, err := db.Exec(catalogSQL); err != nil {
		t.Fatal(err)
	}
	seen := map[string]string{} // a Problem or Why, and the control it is for
	for _, p := range paths {
		controls := []string{p.Control}
		if p.Also != nil {
			controls = append(controls, p.Also.Control)
		}
		for _, c := range controls {
			var ok bool // and fits in a policy name, as choose.sql puts it in one
			var problem, why string
			if err := db.QueryRow(`SELECT could <> '' AND control NOT GLOB '*[^a-zA-Z0-9_+=,.@-]*', problem, why FROM control_text WHERE control = ?`, c).Scan(&ok, &problem, &why); err != nil || !ok {
				t.Errorf("%s has no text, or cannot be in a policy name: %v", c, err)
				continue
			}
			short(t, c+" Problem", fmt.Sprintf(problem, "user"), 60)
			short(t, c+" Why", why, 120)
			for _, text := range []string{problem, why} {
				if other, ok := seen[text]; ok && other != c {
					t.Errorf("%s and %s share the text %q", other, c, text)
				}
				seen[text] = c
			}
		}
	}
}

// A role isn't a user, can't be in a group and can't have user policies, so no
// Problem, Why or Details for a role says so. Transform gives no such finding
// for some of these controls, so the grants are made by hand. not_action always
// leads to a deny.
func TestRoleText(t *testing.T) {
	paths, err := tiam.Paths()
	if err != nil {
		t.Fatal(err)
	}
	db := snapshot(t)
	seen := map[string]bool{}
	for _, p := range paths {
		controls := []string{p.Control}
		if p.Also != nil {
			controls = append(controls, p.Also.Control)
		}
		for _, c := range controls {
			var grants []tiam.ControlGrant
			for _, a := range p.Actions {
				grants = append(grants, tiam.ControlGrant{AssetID: account + "role/privesc4-CreateAccessKey-role", Control: c,
					Grant: tiam.Grant{Policy: labPol, Match: "not_action", Action: a}})
			}
			_, fix, err := withGrants(t.Context(), db, grants)
			if err != nil || fix.NoFix != "" {
				t.Fatalf("%s: %q, %v", c, fix.NoFix, err)
			}
			seen[c] = true
			checkWording(t, fix)
			t.Logf("%s | %s | %s", c, fix.Problem, fix.Why)
			for _, text := range []string{fix.Problem, fix.Why, fix.Details} {
				for _, bad := range []string{"This user", "another user", "its own group", "its group", "group it is in", "join", "and so get"} {
					if strings.Contains(text, bad) {
						t.Errorf("%s says %q of a role: %s", c, bad, text)
					}
				}
				if strings.Contains(text, "itself") && (strings.Contains(c, "USERPOLICY") || strings.Contains(c, "GROUPPOLICY") || strings.Contains(c, "TOGROUP")) {
					t.Errorf("%s says \"itself\" of a role: %s", c, text)
				}
			}
		}
	}
	if len(seen) != 37 {
		t.Errorf("%d controls, want 37", len(seen))
	}
}

// The role of an existing resource of another service isn't in the snapshot, so
// no text for such a path says that it is stronger than the principal.
func TestUnknownRoleIsNotCalledStronger(t *testing.T) {
	paths, err := tiam.Paths()
	if err != nil {
		t.Fatal(err)
	}
	db := snapshot(t)
	if _, err := db.Exec(catalogSQL); err != nil {
		t.Fatal(err)
	}
	bad := regexp.MustCompile(`(?i)\b(stronger|more|administrator|full access)\b`)
	n := 0
	for _, p := range paths {
		if p.Target != "service_resource" {
			continue
		}
		n++
		var text string
		if err := db.QueryRow(`SELECT concat_ws(' | ', could, problem, why, role_could, role_problem, role_why) FROM control_text WHERE control = ?`, p.Control).Scan(&text); err != nil {
			t.Fatal(err)
		}
		if bad.MatchString(text) {
			t.Errorf("%s says %q", p.Control, text)
		}
	}
	if n != 7 {
		t.Errorf("%d paths, want 7", n)
	}
}

// Every reason there is no fix has a short text, or NoFix would be empty.
func TestEveryReasonHasShortText(t *testing.T) {
	db := snapshot(t)
	if _, err := db.Exec(catalogSQL); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query(`SELECT m.name, coalesce(s.text, '') FROM message m LEFT JOIN short s ON s.name = m.name
		WHERE m.name NOT IN ('summary', 'could, no text', 'only policy', 'deny on roles', 'run by another', 'not an ARN')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var name, text string
		if err := rows.Scan(&name, &text); err != nil {
			t.Fatal(err)
		}
		limit := 60
		if slices.Contains([]string{"pass role", "assume role", "five versions", "stale version", "stale inline", "stays attached", "affects one", "affects many", "earlier fixes"}, name) {
			limit = 0
		} else if name == "no room" {
			limit = 74 // it says what doesn't fit where
		}
		short(t, name, strings.ReplaceAll(text, "%s", "x"), limit)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

// Callers pass findings and never see grants, so no text tells them to do
// anything with grants. 'pass role' is about AWS's iam:PassRole, not the caller.
func TestNoTextMentionsGrants(t *testing.T) {
	db := snapshot(t)
	if _, err := db.Exec(catalogSQL); err != nil {
		t.Fatal(err)
	}
	bad := regexp.MustCompile(`(?i)\b(the grants|no grants|pass)\b`)
	for _, table := range []string{"message", "short", "control_text", "step_text"} {
		rows, err := db.Query(`SELECT * FROM ` + table)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		columns, err := rows.Columns()
		if err != nil {
			t.Fatal(err)
		}
		row, into := make([]sql.NullString, len(columns)), make([]any, len(columns))
		for i := range row {
			into[i] = &row[i]
		}
		n := 0
		for rows.Next() {
			if err := rows.Scan(into...); err != nil {
				t.Fatal(err)
			}
			n++
			for _, text := range row[1:] { // the first is the name, which no caller sees
				if row[0].String != "pass role" && bad.MatchString(text.String) {
					t.Errorf("%s %q says %q", table, row[0].String, text.String)
				}
			}
		}
		if err := rows.Err(); err != nil || n == 0 {
			t.Errorf("%s: %d rows, %v", table, n, err)
		}
	}
}

// otherWays ends the summary of every fix.
const otherWays = " Another way to the same access may stay open, such as a role it can assume: check with a new snapshot after the fix."

func TestPrivesc4(t *testing.T) {
	fix := labFix(t, "privesc4-CreateAccessKey")
	if fix.Problem != "This user can take over another user" || fix.Why != "It can create an access key for another user and act as them." {
		t.Errorf("got %q, %q", fix.Problem, fix.Why)
	}
	want := "User privesc4-CreateAccessKey-user could create an access key for another user and act as them. This detaches privesc4-CreateAccessKey, the only policy that allows it." + otherWays
	summary, rest, _ := strings.Cut(fix.Details, "\n\n")
	if summary != want {
		t.Errorf("summary\n got %s\nwant %s", summary, want)
	}
	// the role keeps the policy
	if !strings.Contains(rest, "role privesc4-CreateAccessKey-role: they keep this access and may have their own finding") {
		t.Errorf("Details doesn't say that the role keeps the policy: %q", rest)
	}
	notes := []string{"Others keep the detached policy and may have their own finding: see Details.",
		"Made from a snapshot taken at 2026-12-26T03:41:42Z.", "Take a new one if this user's access has changed since."}
	if !slices.Equal(fix.Notes, notes) || len(fix.Before) != 0 {
		t.Errorf("Before %q, Notes\n got %q\nwant %q", fix.Before, fix.Notes, notes)
	}
}

// A replaced managed document names the snapshot time, the version it was
// made from, and the command that shows the current one.
func TestStaleManaged(t *testing.T) {
	fix := labFix(t, "privesc3-CreateEC2WithExistingIP")
	for _, w := range []string{"captured at 2026-12-26T", "version v1", "aws iam get-policy --policy-arn " + account + "policy/privesc3-CreateEC2WithExistingInstanceProfile", "take a new snapshot", "1 other "} {
		if !strings.Contains(fix.Details, w) {
			t.Errorf("no %q in Details: %s", w, fix.Details)
		}
	}
	if len(fix.Before) != 3 || !strings.Contains(fix.Before[0].Text, "pass a role") || !strings.Contains(fix.Before[2].Text, "the other one in Affects") {
		t.Fatalf("want checks for the role, the version and Affects: %q", fix.Before)
	}
	want := "aws iam get-policy --policy-arn " + account + "policy/privesc3-CreateEC2WithExistingInstanceProfile"
	if fix.Before[1].Command != want || !strings.Contains(fix.Before[1].Text, "Go if it is still v1.") {
		t.Errorf("got %q, want %q", fix.Before[1], want)
	}
}

func TestStaleInline(t *testing.T) {
	db := snapshot(t, q(`UPDATE iam_user SET inline_policies = ? WHERE arn = ?`, inlineJSON("keys", keysAnd), user))
	fix := fixed(t, db, user, control)
	if !hasStep(fix, "Compare inline policy keys", "aws iam get-user-policy --user-name privesc4-CreateAccessKey-user --policy-name keys") {
		t.Errorf("no stale-snapshot check for the inline policy: %q", fix.Before)
	}
}
