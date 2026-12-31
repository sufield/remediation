package iam

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/sufield/stave/pkg/stave"
	tiam "github.com/sufield/transform/iam"
)

// golden is every Fix, or reason there is none. To record it again, delete the
// file and run the test: it never overwrites one.
const golden = "testdata/golden.json"

// outcome is what Remediate returned for one finding: a Fix, or why there is none.
type outcome struct {
	Fix   *recorded `json:",omitempty"`
	NoFix *reason   `json:",omitempty"`
	Error string    `json:",omitempty"`
}

// recorded is a Fix, whose own NoFix is left out when empty.
type recorded struct {
	Fix
	NoFix string `json:",omitempty"`
}

type reason struct{ Text, Details string }

// record checks that a NoFix has nothing else filled in, and an error names
// its finding.
func record(t *testing.T, f stave.Finding, fix Fix, err error) outcome {
	t.Helper()
	principal, control := string(f.AssetID), string(f.ControlID)
	if err != nil {
		text, ok := strings.CutPrefix(err.Error(), "finding "+principal+" "+control+": ")
		if !ok {
			t.Errorf("the error doesn't name %s %s: %v", principal, control, err)
		}
		return outcome{Error: text}
	}
	if fix.Principal != principal || fix.Control != control {
		t.Errorf("a fix for %s %s, want %s %s", fix.Principal, fix.Control, principal, control)
	}
	if fix.NoFix == "" {
		return outcome{Fix: &recorded{Fix: fix}}
	}
	if want := (Fix{Principal: principal, Control: control, NoFix: fix.NoFix, Details: fix.Details}); !reflect.DeepEqual(fix, want) {
		t.Errorf("NoFix with more filled in: %+v", fix)
	}
	return outcome{NoFix: &reason{fix.NoFix, fix.Details}}
}

// withGrants asks about one finding with evidence made by hand: theirs or,
// with none, user's and control's.
func withGrants(ctx context.Context, db *sql.DB, grants []tiam.ControlGrant) (stave.Finding, Fix, error) {
	f := finding(user, control)
	if len(grants) > 0 {
		f = finding(grants[0].AssetID, grants[0].Control)
	}
	fix, err := withFinding(ctx, db, f, grants)
	return f, fix, err
}

func withFinding(ctx context.Context, db *sql.DB, f stave.Finding, grants []tiam.ControlGrant) (Fix, error) {
	meta, err := tiam.CheckSchema(ctx, db)
	if err != nil {
		return Fix{}, err
	}
	fixes, err := remediate(ctx, db, []stave.Finding{f}, meta.CapturedAt, grants, stored(db))
	if err != nil {
		return Fix{}, err
	}
	return fixes[0], nil
}

// stored is Document for a snapshot transform may refuse: its managed,
// trust and inline policies, read now because the snapshot may allow one connection only.
func stored(db *sql.DB) func(string) (json.RawMessage, bool) {
	docs := map[string]json.RawMessage{}
	rows, err := db.Query(`SELECT arn, policy FROM iam_policy WHERE policy IS NOT NULL UNION ALL SELECT 'trust:' || arn, assume_role_policy FROM iam_role
		UNION ALL SELECT 'inline:' || i.arn || ':' || (l.value ->> 'PolicyName'), l.value -> 'PolicyDocument' FROM (SELECT arn, inline_policies FROM iam_user UNION ALL SELECT arn, inline_policies FROM iam_role) i, json_each(i.inline_policies) l`)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
	for rows.Next() {
		var policy, doc string
		if err := rows.Scan(&policy, &doc); err != nil {
			panic(err)
		}
		docs[policy] = json.RawMessage(doc)
	}
	return func(policy string) (json.RawMessage, bool) {
		doc, ok := docs[policy]
		return doc, ok
	}
}

func ask(t *testing.T, db *sql.DB, grants []tiam.ControlGrant) outcome {
	t.Helper()
	f, fix, err := withGrants(context.Background(), db, grants)
	return record(t, f, fix, err)
}

// evident is every finding transform has evidence for, once, and that evidence.
func evident(t *testing.T, db *sql.DB) ([]stave.Finding, []tiam.ControlGrant) {
	t.Helper()
	snap, err := tiam.Transform(context.Background(), db, tiam.Options{})
	if err != nil {
		t.Fatal(err)
	}
	grants, err := snap.Grants()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	var out []stave.Finding
	for _, g := range grants {
		if key := g.AssetID + " " + g.Control; !seen[key] {
			seen[key] = true
			out = append(out, finding(g.AssetID, g.Control))
		}
	}
	return out, grants
}

func statements(s string) string { return `{"Version":"2012-10-17","Statement":` + s + `}` }

// hard are snapshots that pin what the other cases leave open.
var hard = map[string][]stmt{
	"deny name taken twice": slices.Concat(setPolicy(statements(`[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]`)),
		q(`UPDATE iam_user SET inline_policies = json_array(json_object('PolicyName', ?1, 'PolicyDocument', json(?2)), json_object('PolicyName', ?1 || '-2', 'PolicyDocument', json(?2))) WHERE arn = ?3`,
			"remediation-"+control, statements(`[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]`), user)),
	"one statement, not a list":   setPolicy(statements(`{"Resource":"*","Effect":"Allow","Action":["iam:ListUsers","iam:CreateAccessKey"]}`)),
	"question mark":               setPolicy(statements(`[{"Effect":"Allow","Action":"iam:CreateAccessKe?","Resource":"*"}]`)),
	"lower case":                  setPolicy(statements(`[{"Effect":"Allow","Action":["iam:createaccesskey","iam:ListUsers"],"Resource":"*"}]`)),
	"named twice in two cases":    setPolicy(statements(`[{"Effect":"Allow","Action":["iam:createaccesskey","IAM:CreateAccessKey"],"Resource":"*"}]`)),
	"statement dropped, one left": setPolicy(statements(`[{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"*"},{"Sid":"Rest","Effect":"Deny","NotAction":"iam:*","NotResource":["b","a"]}]`)),
	"odd characters and key order": setPolicy(`{ "Statement" : [ {"Resource":"*","Condition":{"StringLike":{"z":"<a&b> é \u0041 $(x) %s {name}","a":[true,1.0,1e3]},"Bool":{"aws:x":"false"}},"Sid":"Z","Action":["iam:CreateAccessKey","iam:ListUsers"],"Effect":"Allow"} ],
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
	key := tiam.Grant{Policy: labPol, Match: "named", Action: "iam:CreateAccessKey"}
	trust := tiam.Grant{Policy: "trust:" + openRole, Match: "named", Action: "sts:AssumeRole"}
	with := func(change func(*tiam.Grant)) tiam.Grant { g := key; change(&g); return g }
	return map[string][]tiam.ControlGrant{
		"none":                  nil,
		"twice":                 append(one(user, control, key), one(user, control, key)...),
		"unknown control":       one(user, "CTL.X", key),
		"action opens nothing":  one(user, control, with(func(g *tiam.Grant) { g.Action = "s3:GetObject" })),
		"a group":               one(group, control, key),
		"not an ARN":            one("someone", control, key),
		"not IAM":               one("arn:aws:sts::1:assumed-role/x/y", control, key),
		"unknown user":          one(account+"user/nobody", control, key),
		"unknown policy":        one(user, control, with(func(g *tiam.Grant) { g.Policy = labPol + "x" })),
		"unknown inline policy": one(user, control, with(func(g *tiam.Grant) { g.Policy = "inline:" + user + ":x" })),
		"no such statement":     one(user, control, with(func(g *tiam.Grant) { g.StatementIndex = 9 })),
		"action not granted":    one(user, "CTL.IAM.ESCALATE.UPDATETRUST.001", with(func(g *tiam.Grant) { g.Action = "iam:UpdateAssumeRolePolicy" })),
		"policy not attached":   one(other, control, key),
		"trust, no role":        one(user, assume, trust),
		"trust, two roles": one(user, assume, func() tiam.Grant {
			trust.Targets = []string{account + "role/privesc4-CreateAccessKey-role", account + "role/conf-open-trust"}
			return trust
		}()),
	}
}

// snapshots are the 31 databases and every case, by the name golden has for them.
func snapshots() map[string]func(*testing.T) *sql.DB {
	out := map[string]func(*testing.T) *sql.DB{}
	for _, l := range labs {
		out[l.name] = func(t *testing.T) *sql.DB { return lab(t, l.name) }
	}
	edited := func(name string, edits []stmt) {
		out["case "+name] = func(t *testing.T) *sql.DB { return snapshot(t, edits) }
	}
	for _, c := range cases {
		edited(c.name, c.edits)
	}
	for name, edits := range hard {
		edited(name, edits)
	}
	edited("stale inline", q(`UPDATE iam_user SET inline_policies = ? WHERE arn = ?`, inlineJSON("keys", keysAnd), user))
	edited("Sid once", setPolicy(sidOnce))
	edited("Sid twice", setPolicy(sidTwice))
	return out
}

// entry is golden's name for a finding in one of the snapshots.
func entry(from string, f stave.Finding) string {
	return from + ": " + string(f.AssetID) + " " + string(f.ControlID)
}

// outcomes asks about every finding in the 31 databases and every case, in one
// call for each snapshot, and with the grants made by hand. Every ARN is moved
// to partition, which is how it starts: "arn:aws:" leaves it as it is. only
// limits it to those golden entries; nil is all.
func outcomes(t *testing.T, partition string, only map[string]bool) map[string]outcome {
	there := func(arn string) string { return strings.ReplaceAll(arn, "arn:aws:", partition) }
	skip := func(name string) bool { return only != nil && !only[strings.ReplaceAll(name, partition, "arn:aws:")] }
	got := map[string]outcome{}
	var mu sync.Mutex
	t.Run("ask", func(t *testing.T) { // returns when every parallel subtest has
		for from, load := range snapshots() {
			if only != nil && !slices.ContainsFunc(slices.Collect(maps.Keys(only)), func(name string) bool { return strings.HasPrefix(name, from+": ") }) {
				continue
			}
			t.Run(from, func(t *testing.T) {
				t.Parallel()
				db := load(t)
				move(t, db, partition)
				findings, _ := evident(t, db)
				findings = slices.DeleteFunc(findings, func(f stave.Finding) bool { return skip(entry(from, f)) })
				fixes, err := Remediate(t.Context(), db, findings)
				if err != nil || len(fixes) != len(findings) {
					t.Fatalf("%d fixes for %d findings, %v", len(fixes), len(findings), err)
				}
				mu.Lock()
				defer mu.Unlock()
				for i, f := range findings {
					got[entry(from, f)] = record(t, f, fixes[i], nil)
				}
			})
		}
	})
	db := snapshot(t)
	move(t, db, partition)
	ask := func(db *sql.DB, grants []tiam.ControlGrant) outcome {
		f := finding(there(user), control)
		for i := range grants {
			g := &grants[i]
			g.AssetID, g.Policy, g.Targets = there(g.AssetID), there(g.Policy), slices.Clone(g.Targets)
			for j := range g.Targets {
				g.Targets[j] = there(g.Targets[j])
			}
			f = finding(grants[0].AssetID, grants[0].Control)
		}
		fix, err := withFinding(t.Context(), db, f, grants)
		return record(t, f, fix, err)
	}
	for name, grants := range byHand() {
		if name = "grants " + name; !skip(name) {
			got[name] = ask(db, grants)
		}
	}
	db = snapshot(t, setPolicy(keysAnd), q(`UPDATE iam_policy_version SET is_default = 0`)) // transform refuses this one
	move(t, db, partition)
	if name := "grants no default version"; !skip(name) {
		got[name] = ask(db, byHand()["twice"])
	}
	return got
}

// move gives every ARN in the snapshot, also those in policies, another partition.
func move(t *testing.T, db *sql.DB, partition string) {
	t.Helper()
	var all strings.Builder
	for table, columns := range tiam.Tables {
		for _, c := range columns {
			if table != "_snapshot_meta" {
				fmt.Fprintf(&all, `UPDATE %s SET "%s" = replace("%[2]s", 'arn:aws:', '%s');`, table, c, partition)
			}
		}
	}
	if _, err := db.Exec(all.String()); err != nil {
		t.Fatal(err)
	}
}

// kinds is what an answer shows of the library: its control and the command of
// each step, or the reason there is no fix.
func kinds(a outcome) []string {
	switch {
	case a.NoFix != nil:
		return []string{a.NoFix.Text}
	case a.Fix == nil:
		return []string{regexp.MustCompile(`"[^"]*"`).ReplaceAllString(a.Error, "")}
	}
	out := []string{a.Fix.Control}
	for _, c := range a.Fix.Commands {
		step := strings.Fields(c)[2]
		if strings.Contains(c, "--policy-name remediation-") {
			step += ", a new deny"
		}
		out = append(out, step)
	}
	return out
}

// opened is the paths that each golden entry from a snapshot opens, by transform's
// evidence: the entry doesn't always show which of a control's paths it was.
func opened(t *testing.T, paths []tiam.Path) map[string][]string {
	out := map[string][]string{}
	for from, load := range snapshots() {
		findings, grants := evident(t, load(t))
		for _, f := range findings {
			granted := map[string]bool{}
			for _, g := range grants {
				if g.AssetID == string(f.AssetID) && g.Control == string(f.ControlID) {
					action, _, _ := strings.Cut(g.Action, " ") // a label may follow
					granted[strings.ToLower(action)] = true
				}
			}
			for _, p := range paths {
				if p.Control == string(f.ControlID) && !slices.ContainsFunc(p.Actions, func(a string) bool { return !granted[strings.ToLower(a)] }) {
					out[entry(from, f)] = append(out[entry(from, f)], "path "+p.PathfindingID)
				}
			}
		}
	}
	return out
}

// oneOfEach picks a golden entry for every kind and every path, and always awsOwned.
func oneOfEach(t *testing.T, all map[string]outcome) map[string]bool {
	paths, err := tiam.Paths()
	if err != nil {
		t.Fatal(err)
	}
	opens := opened(t, paths)
	picked, seen := map[string]bool{}, map[string]bool{}
	for _, name := range append([]string{awsOwned}, slices.Sorted(maps.Keys(all))...) {
		for _, k := range append(kinds(all[name]), opens[name]...) {
			if !seen[k] {
				picked[name], seen[k] = true, true
			}
		}
	}
	for _, p := range paths {
		if !seen["path "+p.PathfindingID] {
			t.Errorf("no golden entry opens path %s", p.PathfindingID)
		}
	}
	return picked
}

// alone is the answer without the check about earlier fixes. That one depends on
// which findings came before, and on the length of the ARNs: see limit_test.go.
func alone(a outcome) outcome {
	if a.Fix == nil {
		return a
	}
	fix := *a.Fix
	fix.Before = slices.DeleteFunc(slices.Clone(fix.Before), func(s Step) bool { return strings.Contains(s.Text, "earlier fixes") })
	if len(fix.Before) == 0 {
		fix.Before = nil
	}
	fix.Details = strings.Join(slices.DeleteFunc(strings.Split(fix.Details, "\n\n"), func(p string) bool { return strings.HasPrefix(p, "Once the earlier fixes ") }), "\n\n")
	a.Fix = &fix
	return a
}

// awsOwned is the golden entry whose policy belongs to AWS.
const awsOwned = "case AWS-managed: " + user + " " + control

// In GovCloud and China a fix is the golden one, but for the partition: checked
// on one golden entry of each kind and path. One edit, detach and deny are applied too,
// and Stave no longer has the finding.
func TestEveryPartition(t *testing.T) {
	file, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]outcome
	if err := json.Unmarshal(file, &want); err != nil {
		t.Fatal(err)
	}
	if want[awsOwned].Fix == nil {
		t.Fatalf("no golden fix for %s", awsOwned)
	}
	picked := oneOfEach(t, want)
	for _, name := range []string{"aws-us-gov", "aws-cn"} {
		partition := "arn:" + name + ":"
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, same := outcomes(t, partition, picked), 0
			for name, a := range got {
				j, _ := json.Marshal(alone(a))
				w, _ := json.Marshal(alone(want[strings.ReplaceAll(name, partition, "arn:aws:")]))
				if bytes.Contains(j, []byte("arn:aws:")) || !bytes.Equal(bytes.ReplaceAll(j, []byte(partition), []byte("arn:aws:")), w) {
					t.Errorf("%s\n got %s\nwant, but for the partition, %s", name, j, w)
				} else {
					same++
				}
			}
			if t.Logf("%s: %d of %d picked entries as in golden", name, same, len(picked)); len(got) != len(picked) {
				t.Errorf("%d outcomes, want %d", len(got), len(picked))
			}
		})
		managed := slices.IndexFunc(cases, func(c testCase) bool { return c.name == "AWS-managed" })
		for _, c := range []struct {
			name, command string
			edits         []stmt
		}{
			{"edit", "create-policy-version", setPolicy(keysAnd)},
			{"detach", "detach-user-policy", nil},
			{"deny", `"Effect":"Deny"`, cases[managed].edits},
		} {
			t.Run(name+" "+c.name, func(t *testing.T) {
				t.Parallel()
				db := snapshot(t, c.edits)
				move(t, db, partition)
				if fix := fixed(t, db, strings.Replace(user, "arn:aws:", partition, 1), control); len(fix.Commands) != 1 || !hasCommand(fix, c.command) {
					t.Errorf("want one %s: %q", c.command, fix.Commands)
				}
			})
		}
	}
}

func TestGolden(t *testing.T) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", " ")
	got := outcomes(t, "arn:aws:", nil)
	for name, a := range got { // the short fields keep to their limits in every answer
		if a.Fix != nil {
			checkWording(t, a.Fix.Fix)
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
	var old map[string]outcome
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
