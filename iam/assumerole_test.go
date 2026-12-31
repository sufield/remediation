package iam

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	tiam "github.com/sufield/transform/iam"
)

const (
	assume   = "CTL.IAM.ESCALATE.ASSUMEROLE.001"
	openRole = account + "role/conf-open-trust" // trusts anyone
	labRole  = account + "role/privesc4-CreateAccessKey-role"
)

func notAction(list string) string {
	return statements(`[{"Effect":"Allow","NotAction":` + list + `,"Resource":"*"}]`)
}

// anyone adds a role that trusts anyone and has full access.
func anyone(arn, name string) []stmt {
	return q(`INSERT INTO iam_role (arn, name, attached_policy_arns, assume_role_policy) VALUES (?, ?, '["arn:aws:iam::aws:policy/AdministratorAccess"]', ?)`, arn, name,
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]}`)
}

// assumable is the roles transform says the principal can assume.
func assumable(t *testing.T, db *sql.DB, principal string) []string {
	t.Helper()
	snap, err := tiam.Transform(context.Background(), db, tiam.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, g := range snap.Evidence(principal, "assume_role") {
		out = append(out, g.Targets...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// However the access came, the deny names the finding's roles and no other.
// fixed checks with transform and Stave that the fix closes the finding, opens
// none, and can be undone.
func TestAssumeRoleDeny(t *testing.T) {
	const second, partner = account + "role/team/second", "arn:aws:iam::111122223333:role/partner"
	named := statements(`[{"Effect":"Allow","Action":["sts:AssumeRole","iam:ListUsers"],"Resource":["` + openRole + `","` + partner + `"]}]`)
	onlyNamed := statements(`[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":["` + openRole + `","` + partner + `"]}]`)
	wildcard := statements(`[{"Effect":"Allow","Action":"sts:*","Resource":"*"}]`)
	for _, c := range []struct {
		name, principal string
		edits           []stmt
		roles           []string
	}{
		{"NotAction, user", user, setPolicy(notAction(`"s3:*"`)), []string{openRole}},
		{"NotAction, role", labRole, setPolicy(notAction(`"s3:*"`)), []string{openRole}},
		{"wildcard", user, setPolicy(wildcard), []string{openRole}},
		{"AWS-managed", user, slices.Concat(q(`INSERT INTO iam_policy VALUES ('arn:aws:iam::aws:policy/Sts', 'Sts', ?)`, wildcard),
			q(`UPDATE iam_user SET attached_policy_arns = '["arn:aws:iam::aws:policy/Sts"]' WHERE arn = ?`, user)), []string{openRole}},
		{"named, on two roles", user, setPolicy(named), []string{openRole}},
		{"named, and nothing else", user, setPolicy(onlyNamed), []string{openRole}},
		{"named, in a group's policy", user, addGroup(inlineJSON("keys", named), nil), []string{openRole}},
		{"two open roles", user, slices.Concat(setPolicy(wildcard), anyone(second, "second")), []string{openRole, second}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			db := snapshot(t, c.edits)
			fix := fixed(t, db, c.principal, assume)
			if len(fix.Commands) != 1 || len(fix.Affects) != 0 {
				t.Fatalf("want one deny, which changes nobody else: %q, %q", fix.Commands, fix.Affects)
			}
			w, err := words(fix.Commands[0])
			if err != nil {
				t.Fatal(err)
			}
			var got, want any
			resource, _ := json.Marshal(c.roles)
			if len(c.roles) == 1 {
				resource, _ = json.Marshal(c.roles[0])
			}
			json.Unmarshal([]byte(w[len(w)-1]), &got)
			json.Unmarshal([]byte(statements(`[{"Effect":"Deny","Action":"sts:AssumeRole","Resource":`+string(resource)+`},`+protect(c.principal)+`]`)), &want)
			g, _ := json.Marshal(got)
			if x, _ := json.Marshal(want); string(g) != string(x) {
				t.Errorf("policy\n got %s\nwant %s", g, x)
			}
			for _, r := range c.roles {
				if name := r[strings.LastIndex(r, "/")+1:]; !hasStep(fix, name, "") {
					t.Errorf("Before doesn't name %s: %q", name, fix.Before)
				}
			}

			// A role the finding is not about: the snapshot has it only now, after
			// the fix, so that transform can say whether it can still be assumed.
			run(t, db, fix.Commands)
			for _, e := range anyone(partner, "partner") {
				if _, err := db.Exec(e.sql, e.args...); err != nil {
					t.Fatal(err)
				}
			}
			if got := assumable(t, db, c.principal); !slices.Equal(got, []string{partner}) {
				t.Errorf("after the fix it can assume %q, want only %s", got, partner)
			}
		})
	}
}

// The deny is on the strong role only, so the user can still assume the harmless
// one. That one gives nothing the user doesn't have: it is no finding, before or
// after the fix, and fixed sees none open.
func TestAssumeRoleHarmless(t *testing.T) {
	const strong, harmless = account + "role/strong", account + "role/harmless"
	db := snapshot(t, setPolicy(statements(`[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":["`+strong+`","`+harmless+`"]},{"Effect":"Allow","Action":"s3:ListAllMyBuckets","Resource":"*"}]`)),
		anyone(strong, "strong"), anyone(harmless, "harmless"),
		q(`UPDATE iam_role SET attached_policy_arns = '[]', inline_policies = ? WHERE arn = ?`, inlineJSON("list", statements(`[{"Effect":"Allow","Action":"s3:ListAllMyBuckets","Resource":"*"}]`)), harmless))
	fix := fixed(t, db, user, assume)
	if len(fix.Commands) != 1 || !hasCommand(fix, `"Resource":"`+strong+`"`) {
		t.Errorf("want one deny, on %s only: %q", strong, fix.Commands)
	}
}

// With no role to name, the deny covers every role.
func TestAssumeRoleNoTargets(t *testing.T) {
	a := ask(t, snapshot(t, setPolicy(notAction(`"s3:*"`))), []tiam.ControlGrant{{AssetID: user, Control: assume,
		Grant: tiam.Grant{Policy: labPol, Match: "not_action", Action: "sts:AssumeRole"}}})
	if a.Fix == nil || len(a.Fix.Commands) != 1 || !strings.Contains(a.Fix.Commands[0], `"Resource":"*"`) {
		t.Errorf("got %+v", a)
	}
}
