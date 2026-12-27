package iam

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The hand-written cases start from the privesc4 lab: a user whose customer
// policy grants iam:CreateAccessKey on other users.
const (
	user    = account + "user/privesc4-CreateAccessKey-user"
	other   = account + "user/conf-reader"
	labPol  = account + "policy/privesc4-CreateAccessKey"
	group   = account + "group/keys"
	control = "CTL.IAM.ESCALATE.CREATEACCESSKEY.001"
	keysAnd = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:CreateAccessKey","iam:ListUsers"],"Resource":"*"}]}`
	keyOnly = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"*"}]}`
)

// stmt is one SQL statement and its arguments.
type stmt struct {
	sql  string
	args []any
}

func q(sql string, args ...any) []stmt { return []stmt{{sql, args}} }

// snapshot is the privesc4 lab with each statement applied.
func snapshot(t *testing.T, edits ...[]stmt) *sql.DB {
	t.Helper()
	db := open(t, filepath.Join("testdata", "privesc4-CreateAccessKey.db"))
	for _, e := range slices.Concat(edits...) {
		if _, err := db.Exec(e.sql, e.args...); err != nil {
			t.Fatalf("%s: %v", e.sql, err)
		}
	}
	return db
}

// setPolicy gives the lab's policy a document, in its default version too.
func setPolicy(doc string) []stmt {
	return []stmt{{`UPDATE iam_policy SET policy = ? WHERE arn = ?`, []any{doc, labPol}},
		{`UPDATE iam_policy_version SET document = ? WHERE policy_arn = ?`, []any{doc, labPol}}}
}

// addGroup makes the group keys, with the user and other in it, and takes the
// lab policy off the user.
func addGroup(inline, attached any) []stmt {
	return []stmt{{`INSERT INTO iam_group VALUES (?, 'keys', ?, ?)`, []any{group, inline, attached}},
		{`UPDATE iam_user SET "groups" = ? WHERE arn IN (?, ?)`, []any{`[{"Arn":"` + group + `","GroupName":"keys"}]`, user, other}},
		{`UPDATE iam_user SET attached_policy_arns = '[]' WHERE arn = ?`, []any{user}}}
}

func inlineJSON(name, doc string) string {
	b, _ := json.Marshal([]map[string]any{{"PolicyName": name, "PolicyDocument": json.RawMessage(doc)}})
	return string(b)
}

func hasCommand(fix Fix, part string) bool {
	return slices.ContainsFunc(fix.Commands, func(c string) bool { return strings.Contains(c, part) })
}

// hasStep: some step of Before has text, and command in its command.
func hasStep(fix Fix, text, command string) bool {
	return slices.ContainsFunc(fix.Before, func(s Step) bool {
		return strings.Contains(s.Text, text) && strings.Contains(s.Command, command)
	})
}

type testCase struct {
	name  string
	edits []stmt
	check func(*testing.T, Fix)
}

// cases are the hand-written snapshots; the golden test reads them too.
var cases = []testCase{
	{"iam:*", setPolicy(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}`), denies},
	{"NotAction", setPolicy(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotAction":"s3:*","Resource":"*"}]}`), denies},
	{"AWS-managed", slices.Concat(
		q(`INSERT INTO iam_policy VALUES ('arn:aws:iam::aws:policy/KeyMaker', 'KeyMaker', ?)`, keyOnly),
		q(`UPDATE iam_user SET attached_policy_arns = '["arn:aws:iam::aws:policy/KeyMaker"]' WHERE arn = ?`, user)), denies},
	{"two policies", q(`UPDATE iam_user SET inline_policies = ? WHERE arn = ?`, inlineJSON("keys", keysAnd), user), func(t *testing.T, f Fix) {
		if len(f.Commands) != 2 || !hasCommand(f, "detach-user-policy") || !hasCommand(f, "put-user-policy --user-name privesc4-CreateAccessKey-user --policy-name keys") {
			t.Errorf("want a detach and an inline edit: %q", f.Commands)
		}
	}},
	{"inline user policy", q(`UPDATE iam_user SET inline_policies = ?, attached_policy_arns = '[]' WHERE arn = ?`, inlineJSON("keys", keyOnly), user), func(t *testing.T, f Fix) {
		if len(f.Commands) != 1 || !hasCommand(f, "delete-user-policy --user-name privesc4-CreateAccessKey-user --policy-name keys") || !strings.Contains(f.Undo[0], "put-user-policy") {
			t.Errorf("want delete-user-policy, undone by put-user-policy: %q %q", f.Commands, f.Undo)
		}
	}},
	{"group managed policy", slices.Concat(setPolicy(keysAnd), addGroup(nil, `["`+labPol+`"]`)), func(t *testing.T, f Fix) {
		if !hasCommand(f, "create-policy-version") || !slices.Contains(f.Affects, group) || !slices.Contains(f.Affects, other) {
			t.Errorf("want a new version, with the group and its other member in Affects: %q %q", f.Commands, f.Affects)
		}
	}},
	{"group inline policy", addGroup(inlineJSON("keys", keyOnly), nil), func(t *testing.T, f Fix) {
		if !hasCommand(f, "delete-group-policy --group-name keys --policy-name keys") || !slices.Contains(f.Affects, other) {
			t.Errorf("want delete-group-policy, with the other member in Affects: %q %q", f.Commands, f.Affects)
		}
	}},
	{"5 versions", slices.Concat(setPolicy(keysAnd), q(`INSERT INTO iam_policy_version VALUES (?1, 'v2', 0, ?2), (?1, 'v3', 0, ?2), (?1, 'v4', 0, ?2), (?1, 'v5', 0, ?2)`,
		labPol, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:ListUsers","Resource":"*"}]}`)), func(t *testing.T, f Fix) {
		if len(f.Commands) != 2 || !strings.Contains(f.Commands[0], "delete-policy-version --policy-arn "+labPol+" --version-id v2") ||
			!strings.Contains(f.Details, "cannot be undone") || !hasStep(f, "needs version v2", "aws iam get-policy-version --policy-arn "+labPol+" --version-id v2") {
			t.Errorf("want v2 deleted first, with a check: %q %q", f.Commands, f.Before)
		}
	}},
	{"shared policy", slices.Concat(setPolicy(keysAnd), q(`UPDATE iam_user SET attached_policy_arns = ? WHERE arn = ?`, `["`+labPol+`"]`, other)), func(t *testing.T, f Fix) {
		if !slices.Contains(f.Affects, other) || slices.Contains(f.Affects, user) {
			t.Errorf("want the other user, not the principal, in Affects: %q", f.Affects)
		}
	}},
	{"named, and a wildcard that doesn't match", setPolicy(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:CreateAccessKey","s3:*"],"Resource":"*"}]}`), func(t *testing.T, f Fix) {
		if len(f.Commands) != 1 || !hasCommand(f, "create-policy-version") || !hasCommand(f, `"Action":["s3:*"]`) {
			t.Errorf("want the name removed in a new version: %q", f.Commands)
		}
	}},
	{"named, and a wildcard that matches", setPolicy(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:CreateAccessKey","IAM:Create*"],"Resource":"*"}]}`), denies},
	{"quote and condition", setPolicy(quoted), func(t *testing.T, f Fix) {
		if !strings.Contains(f.Commands[0], `O'\''Brien`) {
			t.Errorf("single quote not escaped: %s", f.Commands[0])
		}
	}},
}

func TestCases(t *testing.T) {
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			c.check(t, fixed(t, snapshot(t, c.edits), user, control))
		})
	}
}

// Two paths open the same finding: rewriting the policy, and switching it back
// to an old version that allowed more. Blocking one leaves the finding open.
func TestBothPolicyVersionPaths(t *testing.T) {
	db := snapshot(t, setPolicy(statements(`[{"Effect":"Allow","Action":["iam:CreatePolicyVersion","iam:SetDefaultPolicyVersion","iam:ListUsers"],"Resource":"*"}]`)),
		q(`INSERT INTO iam_policy_version VALUES (?, 'v2', 0, ?)`, labPol, statements(`[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]`)))
	fix := fixed(t, db, user, "CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001")
	if len(fix.Commands) != 1 || !hasCommand(fix, `"Action":["iam:ListUsers"]`) {
		t.Errorf("want one new version with neither action: %q", fix.Commands)
	}
}

// quoted has a condition with a single quote in it, and a second statement.
const quoted = `{"Version":"2012-10-17","Statement":[{"Sid":"Keys","Effect":"Allow","Action":["iam:CreateAccessKey","iam:ListUsers"],"Resource":"*",
"Condition":{"StringLike":{"aws:PrincipalTag/team":"O'Brien*"}}},{"Effect":"Allow","Action":"iam:GetUser","Resource":"*"}]}`

func denies(t *testing.T, f Fix) {
	if len(f.Commands) != 1 || !strings.Contains(f.Commands[0], "put-user-policy") || !strings.Contains(f.Commands[0], `"Effect":"Deny"`) ||
		!strings.Contains(f.Commands[0], `"Action":"iam:CreateAccessKey"`) {
		t.Errorf("want one deny of iam:CreateAccessKey: %q", f.Commands)
	}
}

// The edited document keeps every other statement, Sid, condition and
// resource: only the action is gone.
func TestEditKeepsTheRest(t *testing.T) {
	db := snapshot(t, setPolicy(quoted))
	fixed(t, db, user, control)
	// fixed ran Undo last; run Commands again and read the new default
	fix := remedy(t, db, finding(user, control))
	run(t, db, fix.Commands)
	var got string
	if err := db.QueryRow(`SELECT policy FROM iam_policy WHERE arn = ?`, labPol).Scan(&got); err != nil {
		t.Fatal(err)
	}
	var want, have any
	json.Unmarshal([]byte(strings.Replace(quoted, `"iam:CreateAccessKey",`, "", 1)), &want)
	json.Unmarshal([]byte(got), &have)
	w, _ := json.Marshal(want)
	h, _ := json.Marshal(have)
	if string(w) != string(h) {
		t.Errorf("edited policy\n got %s\nwant %s", h, w)
	}
}

// A statement whose Action is an empty list applies to nothing. An edit of
// another statement in the policy keeps it as it is.
func TestEditKeepsEmptyAction(t *testing.T) {
	const empty = `{"Action":[],"Effect":"Allow","Resource":"*","Sid":"Nothing"}`
	db := snapshot(t, setPolicy(statements(`[`+empty+`,{"Effect":"Allow","Action":["iam:CreateAccessKey","iam:ListUsers"],"Resource":"*"}]`)))
	fix := fixed(t, db, user, control)
	if want := `"Statement":[` + empty + `,{"Action":["iam:ListUsers"],"Effect":"Allow","Resource":"*"}]`; len(fix.Commands) != 1 || !hasCommand(fix, want) {
		t.Errorf("want one edit with %s: %q", want, fix.Commands)
	}
}

// Sid A twice: in sidOnce one statement grants the action, in sidTwice both do.
const (
	sidOnce = `{"Version":"2012-10-17","Statement":[{"Sid":"A","Effect":"Allow","Action":["iam:CreateAccessKey","iam:ListUsers"],"Resource":"*"},
{"Sid":"A","Effect":"Allow","Action":"iam:GetUser","Resource":"*"}]}`
	sidTwice = `{"Version":"2012-10-17","Statement":[{"Sid":"A","Effect":"Allow","Action":["iam:CreateAccessKey","iam:ListUsers"],"Resource":"*"},
{"Sid":"A","Effect":"Allow","Action":["iam:CreateAccessKey","iam:GetUser"],"Resource":"*"}]}`
)

// A repeated Sid: the statement's position says which one to change.
func TestRepeatedSid(t *testing.T) {
	fixed(t, snapshot(t, setPolicy(sidOnce)), user, control)
	for _, principal := range []string{user, labRole} {
		fix := fixed(t, snapshot(t, setPolicy(sidTwice)), principal, control)
		if len(fix.Commands) != 1 || !hasCommand(fix, `"Action":["iam:ListUsers"]`) || !hasCommand(fix, `"Action":["iam:GetUser"]`) {
			t.Errorf("want one new version, with the action out of both statements: %q", fix.Commands)
		}
	}
}
