package iam

import (
	"strings"
	"testing"

	tiam "github.com/sufield/transform/iam"
)

const assume = "CTL.IAM.ESCALATE.ASSUMEROLE.001"

func notAction(list string) string {
	return statements(`[{"Effect":"Allow","NotAction":` + list + `,"Resource":"*"}]`)
}

// conf-open-trust trusts anyone, and the policy allows sts:AssumeRole only
// through NotAction: transform doesn't label that. fixed checks with transform
// and Stave that the fix closes the finding, opens none, and can be undone.
func TestNotActionAssumeRole(t *testing.T) {
	for kind, principal := range map[string]string{"user": user, "role": account + "role/privesc4-CreateAccessKey-role"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			db := snapshot(t, setPolicy(notAction(`"s3:*"`)))
			if fix := remedy(t, db, finding(principal, assume)); fix.NoFix != "" {
				t.Fatalf("no fix: %s", fix.NoFix)
			}
			fix := fixed(t, db, principal, assume)
			if len(fix.Commands) != 1 || !strings.HasPrefix(fix.Commands[0], "aws iam put-"+kind+"-policy ") ||
				!strings.Contains(fix.Commands[0], `"Effect":"Deny"`) || !strings.Contains(fix.Commands[0], `"Action":"sts:AssumeRole"`) {
				t.Errorf("want one deny of sts:AssumeRole: %q", fix.Commands)
			}
		})
	}
}

// The statement decides, not the label: what NotAction lists it doesn't allow,
// what it leaves out it does, for any control and with or without the label.
func TestNotActionStatement(t *testing.T) {
	deny := statements(`[{"Effect":"Deny","NotAction":"s3:*","Resource":"*"}]`)
	twice := statements(`[{"Sid":"A","Effect":"Allow","NotAction":"s3:*","Resource":"*"},{"Sid":"A","Effect":"Allow","NotAction":"ec2:*","Resource":"*"}]`)
	for _, c := range []struct {
		name, doc, control, action, statement string
		allowed                               bool
	}{
		{"listed", notAction(`["s3:*","sts:AssumeRole"]`), assume, "sts:AssumeRole", "#0", false},
		{"listed, not in a list", notAction(`"sts:AssumeRole"`), assume, "sts:AssumeRole", "#0", false},
		{"listed in another case", notAction(`"STS:assumerole"`), assume, "sts:AssumeRole", "#0", false},
		{"listed by a wildcard", notAction(`"sts:Assume*"`), assume, "sts:AssumeRole", "#0", false},
		{"listed, another control", notAction(`"iam:CreateAccessKey"`), control, "iam:CreateAccessKey", "#0", false},
		{"a Deny", deny, assume, "sts:AssumeRole", "#0", false},
		{"not listed", notAction(`["s3:*","sts:AssumeRoleWithSAML"]`), assume, "sts:AssumeRole", "#0", true},
		{"not listed, another control", notAction(`"s3:*"`), control, "iam:CreateAccessKey", "#0", true},
		{"a bracket is no wildcard", notAction(`"sts:[A]*"`), assume, "sts:AssumeRole", "#0", true},
		{"a Sid used twice", twice, assume, "sts:AssumeRole", "A", true},
	} {
		for _, label := range []string{"", " (NotAction)"} {
			t.Run(c.name+label, func(t *testing.T) {
				_, fix, err := withGrants(t.Context(), snapshot(t, setPolicy(c.doc)), []tiam.ControlGrant{{AssetID: user, Control: c.control,
					Grant: tiam.Grant{Policy: labPol, Statement: c.statement, Action: c.action + label}}})
				if err != nil {
					t.Fatal(err)
				}
				if !c.allowed && fix.NoFix != "Take a new snapshot: the policy doesn't allow this action" {
					t.Errorf("want not granted, got %+v", fix)
				}
				if c.allowed && (len(fix.Commands) != 1 || !strings.Contains(fix.Commands[0], `"Effect":"Deny"`) || !strings.Contains(fix.Commands[0], `"Action":"`+c.action+`"`)) {
					t.Errorf("want one deny of %s, got %+v", c.action, fix)
				}
			})
		}
	}
}
