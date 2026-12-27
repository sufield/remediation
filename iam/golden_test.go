package iam

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	tiam "github.com/sufield/transform/iam"
)

// golden is every Fix, or reason there is none. To record it again, delete the
// file and run the test: it never overwrites one.
const golden = "testdata/golden.json"

// answer is what Remediate returned: a Fix, or why there is none.
type answer struct {
	Fix   *Fix        `json:",omitempty"`
	NoFix *NoFixError `json:",omitempty"`
	Error string      `json:",omitempty"`
}

func ask(db *sql.DB, grants []tiam.ControlGrant) answer {
	fix, err := Remediate(context.Background(), db, grants)
	var noFix *NoFixError
	switch {
	case errors.As(err, &noFix):
		return answer{NoFix: noFix}
	case err != nil:
		return answer{Error: err.Error()}
	}
	return answer{Fix: &fix}
}

// byFinding runs transform and groups its grants by principal and control.
func byFinding(t *testing.T, db *sql.DB) map[string][]tiam.ControlGrant {
	t.Helper()
	snap, err := tiam.Transform(context.Background(), db, tiam.Options{})
	if err != nil {
		t.Fatal(err)
	}
	grants, err := snap.Grants()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]tiam.ControlGrant{}
	for _, g := range grants {
		out[g.AssetID+" "+g.Control] = append(out[g.AssetID+" "+g.Control], g)
	}
	return out
}

func statements(s string) string { return `{"Version":"2012-10-17","Statement":` + s + `}` }

// hard are snapshots that pin what the other cases leave open.
var hard = map[string][]stmt{
	"deny name taken twice": slices.Concat(setPolicy(statements(`[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]`)),
		q(`UPDATE iam_user SET inline_policies = json_array(json_object('PolicyName', ?1, 'PolicyDocument', json(?2)), json_object('PolicyName', ?1 || '-2', 'PolicyDocument', json(?2))) WHERE arn = ?3`,
			"remediation-"+control, statements(`[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]`), user)),
	"one statement, not a list":   setPolicy(statements(`{"Resource":"*","Effect":"Allow","Action":["iam:ListUsers","iam:CreateAccessKey"]}`)),
	"question mark":               setPolicy(statements(`[{"Effect":"Allow","Action":"iam:CreateAccessKe?","Resource":"*"}]`)),
	"lower case":                  setPolicy(statements(`[{"Effect":"allow","Action":["iam:createaccesskey","iam:ListUsers"],"Resource":"*"}]`)),
	"named twice in two cases":    setPolicy(statements(`[{"Effect":"Allow","Action":["iam:createaccesskey","IAM:CreateAccessKey"],"Resource":"*"}]`)),
	"statement dropped, one left": setPolicy(statements(`[{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"*"},{"Sid":"Rest","Effect":"Deny","NotAction":"iam:*","NotResource":["b","a"]}]`)),
	"odd characters and key order": setPolicy(`{ "Statement" : [ {"Resource":"*","Condition":{"StringLike":{"z":"<a&b> é \u0041 $(x) %s {name}","a":[true,1.0,1e3,null]},"Bool":{"aws:x":"false"}},"Sid":"Z","Action":["iam:CreateAccessKey","iam:ListUsers"],"Effect":"Allow"} ],
 "Id":"it's \"here\" \\ and\nthere", "Version":"2012-10-17"}`),
	"two actions, two paths":     setPolicy(statements(`[{"Effect":"Allow","Action":["iam:SetDefaultPolicyVersion","iam:ListUsers"],"Resource":"*"},{"Effect":"Allow","Action":["iam:CreatePolicyVersion","iam:SetDefaultPolicyVersion"],"Resource":"*"}]`)),
	"PassRole to three services": setPolicy(statements(`[{"Effect":"Allow","Action":["iam:PassRole","ec2:*","lambda:*"],"Resource":"*"},{"Effect":"Allow","Action":["cloudformation:*","glue:*"],"Resource":"*"}]`)),
	"everything":                 setPolicy(statements(`[{"Effect":"Allow","Action":["iam:*","sts:*","ec2:*","ssm:*","lambda:*","glue:*","sagemaker:*","codebuild:*"],"Resource":"*"}]`)),
	"five versions, old default": slices.Concat(setPolicy(keysAnd), q(`DELETE FROM iam_policy_version WHERE policy_arn = ?`, labPol),
		q(`INSERT INTO iam_policy_version VALUES (?1, 'v10', 0, ?2), (?1, 'v2', 1, ?2), (?1, 'v11', 0, ?2), (?1, 'v9', 0, ?2), (?1, 'v12', 0, ?2)`, labPol, keysAnd)),
	"detach from user and group": slices.Concat(addGroup(nil, `["`+labPol+`"]`),
		q(`UPDATE iam_user SET attached_policy_arns = json_array(?) WHERE arn = ?`, labPol, user),
		q(`INSERT INTO iam_group VALUES (?, 'spare', NULL, json_array(?))`, account+"group/spare", labPol)),
	"group inline edit": addGroup(inlineJSON("keys", keysAnd), nil),
	"deny and edit": slices.Concat(setPolicy(statements(`[{"Effect":"Allow","Action":"iam:Create*","Resource":"*"}]`)),
		q(`UPDATE iam_user SET inline_policies = ? WHERE arn = ?`, inlineJSON("it's", keysAnd), user)),
}

// byHand are grants transform would not give, on the privesc4 snapshot.
func byHand() map[string][]tiam.ControlGrant {
	one := func(principal, control string, g tiam.Grant) []tiam.ControlGrant {
		return []tiam.ControlGrant{{AssetID: principal, Control: control, Grant: g}}
	}
	key := tiam.Grant{Policy: labPol, Statement: "#0", Action: "iam:CreateAccessKey"}
	with := func(change func(*tiam.Grant)) tiam.Grant { g := key; change(&g); return g }
	assume := "CTL.IAM.ESCALATE.ASSUMEROLE.001"
	return map[string][]tiam.ControlGrant{
		"none":                  nil,
		"two principals":        append(one(user, control, key), one(other, control, key)...),
		"two controls":          append(one(user, control, key), one(user, assume, key)...),
		"twice":                 append(one(user, control, key), one(user, control, key)...),
		"unknown control":       one(user, "CTL.X", key),
		"action opens nothing":  one(user, control, with(func(g *tiam.Grant) { g.Action = "s3:GetObject" })),
		"a group":               one(group, control, key),
		"not an ARN":            one("someone", control, key),
		"not IAM":               one("arn:aws:sts::1:assumed-role/x/y", control, key),
		"unknown user":          one(account+"user/nobody", control, key),
		"unknown policy":        one(user, control, with(func(g *tiam.Grant) { g.Policy = labPol + "x" })),
		"unknown inline policy": one(user, control, with(func(g *tiam.Grant) { g.Policy = "inline:" + user + ":x" })),
		"no such statement":     one(user, control, with(func(g *tiam.Grant) { g.Statement = "#9" })),
		"no such Sid":           one(user, control, with(func(g *tiam.Grant) { g.Statement = "Nope" })),
		"action not granted":    one(user, "CTL.IAM.ESCALATE.UPDATETRUST.001", with(func(g *tiam.Grant) { g.Action = "iam:UpdateAssumeRolePolicy" })),
		"policy not attached":   one(other, control, key),
		"trust, no role":        one(user, assume, tiam.Grant{Policy: "trust:x", Statement: "#0", Action: "sts:AssumeRole"}),
		"trust, two roles": one(user, assume, tiam.Grant{Policy: "trust:x", Statement: "#0", Action: "sts:AssumeRole",
			Targets: []string{account + "role/privesc4-CreateAccessKey-role", account + "role/conf-open-trust"}}),
	}
}

// answers asks about every finding in the 31 databases, every case and the
// grants made by hand.
func answers(t *testing.T) map[string]answer {
	got := map[string]answer{}
	add := func(from string, db *sql.DB) {
		for finding, grants := range byFinding(t, db) {
			got[from+": "+finding] = ask(db, grants)
		}
	}
	for _, l := range labs {
		add(l.name, open(t, filepath.Join("testdata", l.name+".db")))
	}
	for _, c := range cases {
		add("case "+c.name, snapshot(t, c.edits))
	}
	for name, edits := range hard {
		add("case "+name, snapshot(t, edits))
	}
	add("case stale inline", snapshot(t, q(`UPDATE iam_user SET inline_policies = ? WHERE arn = ?`, inlineJSON("keys", keysAnd), user)))
	add("case Sid once", snapshot(t, setPolicy(sidOnce)))
	add("case Sid twice", snapshot(t, setPolicy(sidTwice)))
	db := snapshot(t)
	for name, grants := range byHand() {
		got["grants "+name] = ask(db, grants)
	}
	db = snapshot(t, setPolicy(keysAnd), q(`UPDATE iam_policy_version SET is_default = 0`)) // transform refuses this one
	got["grants no default version"] = ask(db, byHand()["twice"])
	return got
}

func TestGolden(t *testing.T) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", " ")
	got := answers(t)
	for name, a := range got { // the short fields keep to their limits in every answer
		if a.Fix != nil {
			checkWording(t, *a.Fix)
		} else if a.NoFix != nil {
			short(t, name, a.NoFix.Text, 60)
		}
	}
	if err := e.Encode(got); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(golden)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(golden, b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Fatalf("%s was missing: wrote it from this code; check it and run again", golden)
	} else if err != nil {
		t.Fatal(err)
	}
	var old map[string]answer
	if err := json.Unmarshal(want, &old); err != nil {
		t.Fatal(err)
	}
	same := 0
	for name, w := range old {
		wj, _ := json.Marshal(w)
		gj, _ := json.Marshal(got[name])
		if bytes.Equal(wj, gj) {
			same++
		} else {
			t.Errorf("%s\n got %s\nwant %s", name, gj, wj)
		}
	}
	t.Logf("golden: %d of %d identical", same, len(old))
	if !t.Failed() && !bytes.Equal(b.Bytes(), want) {
		t.Errorf("%s: bytes differ, though every entry matches: is a case new?", golden)
	}
}
