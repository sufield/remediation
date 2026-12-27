package iam

import (
	"database/sql"
	"encoding/json"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// encode stores every policy of the snapshot as f gives it.
func encode(t *testing.T, db *sql.DB, f func(string) string) {
	t.Helper()
	for _, c := range [][2]string{{"iam_policy", "policy"}, {"iam_policy_version", "document"}, {"iam_role", "assume_role_policy"},
		{"iam_user", "inline_policies"}, {"iam_role", "inline_policies"}, {"iam_group", "inline_policies"}} {
		rows, err := db.Query(`SELECT rowid, ` + c[1] + ` FROM ` + c[0] + ` WHERE ` + c[1] + ` IS NOT NULL`)
		if err != nil {
			t.Fatal(err)
		}
		docs := map[int]string{}
		for rows.Next() {
			var id int
			var doc string
			if err := rows.Scan(&id, &doc); err != nil {
				t.Fatal(err)
			}
			docs[id] = doc
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		for id, doc := range docs {
			if c[1] == "inline_policies" {
				var list []struct {
					PolicyName     string
					PolicyDocument json.RawMessage
				}
				if err := json.Unmarshal([]byte(doc), &list); err != nil {
					t.Fatal(err)
				}
				for i := range list {
					list[i].PolicyDocument, _ = json.Marshal(f(string(list[i].PolicyDocument)))
				}
				b, _ := json.Marshal(list)
				doc = string(b)
			} else {
				doc = f(doc)
			}
			if _, err := db.Exec(`UPDATE `+c[0]+` SET `+c[1]+` = ? WHERE rowid = ?`, doc, id); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// The same snapshot, plain and URL-encoded, gives the same fixes: a managed
// and an inline policy that name the action, a wildcard, a NotAction and
// trust policies. Each has a space, a + and a non-ASCII character.
func TestEncodedPolicies(t *testing.T) {
	doc := func(actions string) string {
		return statements(`[{"Effect":"Allow",` + actions + `,"Resource":"*","Condition":{"StringLike":{"aws:PrincipalTag/team":["José + 100% \"ops\"","日本 %41"]}}}]`)
	}
	edits := slices.Concat(setPolicy(doc(`"Action":["iam:CreateAccessKey","iam:ListUsers"]`)),
		q(`UPDATE iam_user SET inline_policies = ? WHERE arn = ?`, inlineJSON("named", doc(`"Action":["iam:CreateAccessKey","iam:GetUser"]`)), user),
		q(`UPDATE iam_user SET inline_policies = ? WHERE arn = ?`, inlineJSON("wildcard", doc(`"Action":"iam:Create*"`)), other),
		q(`UPDATE iam_role SET inline_policies = ? WHERE arn = ?`, inlineJSON("not", doc(`"NotAction":"s3:*"`)), labRole))
	plain := snapshot(t, edits)
	findings, _ := evident(t, plain)
	want, err := Remediate(t.Context(), plain, findings)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range [][2]string{{user, control}, {other, control}, {labRole, control}, {labRole, assume}} {
		i := slices.IndexFunc(want, func(x Fix) bool { return x.Principal == f[0] && x.Control == f[1] })
		if i < 0 || want[i].NoFix != "" {
			t.Fatalf("no fix for %q to compare", f)
		}
	}
	for name, f := range map[string]func(string) string{
		"space as +":   url.QueryEscape,
		"space as %20": func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			db := snapshot(t, edits)
			encode(t, db, f)
			got, err := Remediate(t.Context(), db, findings)
			if err != nil {
				t.Fatal(err)
			}
			same := 0
			for i := range want {
				if reflect.DeepEqual(got[i], want[i]) {
					same++
				} else {
					t.Errorf("%s %s\n got %+v\nwant %+v", want[i].Principal, want[i].Control, got[i], want[i])
				}
			}
			t.Logf("%d of %d fixes the same", same, len(want))
			fixed(t, db, user, control)
		})
	}
}
