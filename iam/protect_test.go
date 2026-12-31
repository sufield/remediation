package iam

import (
	"path/filepath"
	"strings"
	"testing"
)

const stopsIt = " and stops it from removing that policy"

// document is the policy of a fix with one command that writes one.
func document(t *testing.T, fix Fix) string {
	t.Helper()
	if len(fix.Commands) != 1 {
		t.Fatalf("want one command: %q", fix.Commands)
	}
	w, err := words(fix.Commands[0])
	if err != nil {
		t.Fatal(err)
	}
	return w[len(w)-1]
}

// protect is the statement that stops a user or role from removing its new Deny.
func protect(principal string) string {
	kind := "User"
	if strings.Contains(principal, ":role/") {
		kind = "Role"
	}
	return `{"Action":["iam:Delete` + kind + `Policy","iam:Put` + kind + `Policy"],"Effect":"Deny","Resource":"` + principal + `"}`
}

// Every new Deny also denies the two actions that can remove it, but for one that
// it already denies on every resource.
func TestDenyProtectsItself(t *testing.T) {
	const all = `","Effect":"Deny","Resource":"*"},`
	for _, c := range []struct{ name, principal, control, want string }{
		{"user", user, control, `{"Action":"iam:CreateAccessKey` + all + protect(user)},
		{"role", labRole, control, `{"Action":"iam:CreateAccessKey` + all + protect(labRole)},
		{"sts:AssumeRole, user", user, assume, `{"Action":"sts:AssumeRole","Effect":"Deny","Resource":"` + openRole + `"},` + protect(user)},
		{"sts:AssumeRole, role", labRole, assume, `{"Action":"sts:AssumeRole","Effect":"Deny","Resource":"` + openRole + `"},` + protect(labRole)},
		{"iam:PutUserPolicy, user", user, "CTL.IAM.ESCALATE.PUTUSERPOLICY.001",
			`{"Action":"iam:PutUserPolicy` + all + `{"Action":"iam:DeleteUserPolicy","Effect":"Deny","Resource":"` + user + `"}`},
		{"iam:PutRolePolicy, role", labRole, "CTL.IAM.ESCALATE.PUTROLEPOLICY.001",
			`{"Action":"iam:PutRolePolicy` + all + `{"Action":"iam:DeleteRolePolicy","Effect":"Deny","Resource":"` + labRole + `"}`},
		{"iam:PutRolePolicy, user", user, "CTL.IAM.ESCALATE.PUTROLEPOLICY.001", `{"Action":"iam:PutRolePolicy` + all + protect(user)},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			fix := remedy(t, snapshot(t, setPolicy(notAction(`"s3:*"`))), finding(c.principal, c.control))
			if got, want := document(t, fix), `{"Statement":[`+c.want+`],"Version":"2012-10-17"}`; got != want {
				t.Errorf("policy\n got %s\nwant %s", got, want)
			}
			kind := "user"
			if c.principal == labRole {
				kind = "role"
			}
			if !strings.Contains(fix.Details, stopsIt+".") || !strings.Contains(fix.Details, "\n\nSomeone other than this "+kind+" should run this fix and its Undo: the new policy stops this "+kind+" from changing its own inline policies.") {
				t.Errorf("Details doesn't say that it stops the principal, and that someone else should run the fix: %s", fix.Details)
			}
		})
	}
	if fix := remedy(t, snapshot(t), finding(user, control)); strings.Contains(fix.Details, "removing that policy") || strings.Contains(fix.Details, "Someone other") {
		t.Errorf("no new policy, but Details has its text: %s", fix.Details)
	}
}

// A Deny from an older fix, without that statement, closes nothing: who may do
// iam:* deletes it. A new fix still closes the finding, with a second policy.
func TestOldDenyStillThere(t *testing.T) {
	for _, principal := range []string{user, labRole} {
		kind, name := "user", user[strings.LastIndex(user, "/")+1:]
		if principal == labRole {
			kind, name = "role", labRole[strings.LastIndex(labRole, "/")+1:]
		}
		for c, old := range map[string]string{control: `{"Effect":"Deny","Action":"iam:CreateAccessKey","Resource":"*"}`, assume: `{"Effect":"Deny","Action":"sts:AssumeRole","Resource":"` + openRole + `"}`} {
			t.Run(kind+" "+c, func(t *testing.T) {
				t.Parallel()
				db := snapshot(t, setPolicy(policy(allow("*", "iam:*", "sts:AssumeRole"))), inline(kind, name, "remediation-"+c, policy(old)))
				if fix := fixed(t, db, principal, c); !hasCommand(fix, "--policy-name remediation-"+c+"-2 ") || !strings.HasSuffix(document(t, fix), protect(principal)+`],"Version":"2012-10-17"}`) {
					t.Errorf("want one more Deny, which protects itself: %q", fix.Commands)
				}
			})
		}
	}
}

// In these two labs as captured, only the administrator can use the role that the
// user may change: that gives the user nothing, so there is no finding.
func TestRoleThatNobodyCanUse(t *testing.T) {
	for _, l := range labs {
		if l.name != "privesc9-AttachRolePolicy" && l.name != "privesc12-PutRolePolicy" {
			continue
		}
		db := open(t, filepath.Join("testdata", l.name+".db"))
		for f := range findings(t, db) {
			if strings.HasPrefix(f, account+l.principal+" ") {
				t.Errorf("%s: finding %s", l.name, f)
			}
		}
		if fix := remedy(t, db, finding(account+l.principal, "CTL.IAM.ESCALATE."+l.control)); fix.NoFix == "" {
			t.Errorf("%s: a fix, though nothing is open: %q", l.name, fix.Commands)
		}
	}
}
