package iam

import (
	"database/sql"
	"regexp"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"
	tiam "github.com/sufield/transform/iam"
)

// The three jobs stay apart: choose.sql has no wording and no commands,
// write.sql sees only the plan, and neither interprets a policy.
func TestPartsStayApart(t *testing.T) {
	var catalog []string
	for _, m := range regexp.MustCompile(`CREATE TEMP TABLE (\w+)`).FindAllStringSubmatch(catalogSQL, -1) {
		catalog = append(catalog, m[1])
	}
	if len(catalog) == 0 {
		t.Fatal("found no table in catalog.sql")
	}
	const interprets = `NotAction|\bSid\b`
	for _, c := range []struct{ name, text, never string }{
		{"choose.sql", chooseSQL, `aws |\b(` + strings.Join(catalog, "|") + `)\b|` + interprets},
		{"write.sql", writeSQL, `\biam_|\bevidence\b|\bpaths?\b|` + interprets},
	} {
		for i, line := range strings.Split(c.text, "\n") {
			if bad := regexp.MustCompile(c.never).FindString(line); bad != "" {
				t.Errorf("%s:%d has %q: %s", c.name, i+1, bad, line)
			}
		}
	}
}

// write.sql turns a plan into text with no snapshot, evidence or choose.sql.
func TestWriteAlone(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, q := range []string{`CREATE TEMP TABLE finding (principal TEXT, control TEXT, captured_at TEXT)`, planSQL, catalogSQL,
		`INSERT INTO finding VALUES ('arn:x', '` + control + `', '2026-12-26T00:00:00Z')`,
		`INSERT INTO who VALUES ('arn:x', 'user', 'x', 0), ('arn:y', 'role', 'y', 1)`,
		`INSERT INTO step VALUES (1, 0, 'delete inline', 'user', '["x","it''s"]', '["x","it''s","{}"]', '["x","it''s"]', '["it''s","x"]')`,
		`INSERT INTO remark VALUES (1, 0, 'before', 'stale inline', '["it''s","user","x"]', '["it''s","user","x"]')`, writeSQL} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%.60s: %v", q, err)
		}
	}
	got := map[string]string{}
	rows, err := db.Query(`SELECT kind, text, command FROM answer`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var kind, text, command string
		if err := rows.Scan(&kind, &text, &command); err != nil {
			t.Fatal(err)
		}
		got[kind] += text + command
	}
	if want := `aws iam delete-user-policy --user-name x --policy-name 'it'\''s'`; got["command"] != want || got["affects"] != "arn:y" || !strings.Contains(got["before"], "get-user-policy") {
		t.Errorf("got %q, want the command %s", got, want)
	}
}

// Evidence that doesn't fit the snapshot costs its own finding the fix, with
// a reason, and no other finding.
func TestEvidenceDoesNotFit(t *testing.T) {
	good := byHand()["twice"][0]
	for _, c := range []struct {
		name          string
		change        func(*tiam.Grant)
		noFix, detail string
	}{
		{"policy not in the snapshot", func(g *tiam.Grant) { g.Policy += "x" },
			"Take a new snapshot: a policy is missing from this one", "policy " + labPol + "x is not in the snapshot"},
		{"statement past the last", func(g *tiam.Grant) { g.StatementIndex = 1 },
			"Take a new snapshot: a policy statement is not in this one", "policy " + labPol + " has no statement #1"},
		{"statement before the first", func(g *tiam.Grant) { g.StatementIndex = -1 },
			"Take a new snapshot: a policy statement is not in this one", "policy " + labPol + " has no statement #-1"},
		{"no Match", func(g *tiam.Grant) { g.Match = "" },
			"Update this library: it can't read this evidence", `transform says policy ` + labPol + ` allows iam:CreateAccessKey by "", which this library doesn't know`},
		{"unknown Match", func(g *tiam.Grant) { g.Match = "guess" },
			"Update this library: it can't read this evidence", `transform says policy ` + labPol + ` allows iam:CreateAccessKey by "guess", which this library doesn't know`},
	} {
		t.Run(c.name, func(t *testing.T) {
			bad, fine := good, good
			c.change(&bad.Grant)
			fine.AssetID = labRole
			db := snapshot(t)
			fixes, err := remediate(t.Context(), db, []stave.Finding{finding(user, control), finding(labRole, control)}, "2026-12-26T00:00:00Z",
				[]tiam.ControlGrant{good, bad, fine}, stored(db))
			if err != nil {
				t.Fatal(err)
			}
			if f := fixes[0]; f.NoFix != c.noFix || f.Details != c.detail || len(f.Commands) != 0 {
				t.Errorf("got %+v\nwant %q, %q", f, c.noFix, c.detail)
			}
			if fixes[1].NoFix != "" || len(fixes[1].Commands) != 1 {
				t.Errorf("the other finding lost its fix: %+v", fixes[1])
			}
		})
	}
}

// transform has checked every document, so a Statement that can't be read is a
// fault, not a reason for NoFix.
func TestStatementUnreadable(t *testing.T) {
	for _, doc := range []string{`{"Version":"2012-10-17"}`, statements(`"x"`), statements(`7`)} {
		_, fix, err := withGrants(t.Context(), snapshot(t, setPolicy(doc)), byHand()["twice"])
		if err == nil || !strings.Contains(err.Error(), "policy "+labPol+": Statement: ") {
			t.Errorf("%s: want an error that names the policy, got %v, %+v", doc, err, fix)
		}
	}
}

// transform's Match decides between an edit and a deny, whatever the action's label says.
func TestMatchDecides(t *testing.T) {
	for match, command := range map[string]string{"named": "detach-user-policy", "wildcard": `"Effect":"Deny"`, "not_action": `"Effect":"Deny"`} {
		for _, label := range []string{"", " (NotAction)"} {
			g := byHand()["twice"][0]
			g.Match, g.Action = match, g.Action+label
			if a := ask(t, snapshot(t), []tiam.ControlGrant{g}); a.Fix == nil || len(a.Fix.Commands) != 1 || !strings.Contains(a.Fix.Commands[0], command) {
				t.Errorf("%s%s: want %s, got %+v", match, label, command, a)
			}
		}
	}
}
