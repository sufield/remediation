package iam

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"
	tiam "github.com/sufield/transform/iam"
)

// me is the principal of every round, twin a second way to what a fix takes away.
const list = "s3:ListAllMyBuckets" // all that a harmless target may do; me may too

func allow(resource string, actions ...string) string {
	b, _ := json.Marshal(map[string]any{"Effect": "Allow", "Action": actions, "Resource": resource})
	return string(b)
}

func policy(stmts ...string) string { return statements("[" + strings.Join(stmts, ",") + "]") }

// add makes a user, role or group with one inline policy. A role trusts the
// account, and every service that a path passes a role to.
func add(kind, name, doc string) []stmt {
	arn := account + kind + "/" + name
	out := q(`INSERT INTO iam_`+kind+` (arn, name, inline_policies) VALUES (?, ?, ?)`, arn, name, inlineJSON("own", doc))
	if kind == "role" {
		out = append(out, q(`UPDATE iam_role SET assume_role_policy = ? WHERE arn = ?`, policy(`{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"`+account+`root","Service":["ec2.amazonaws.com","lambda.amazonaws.com","glue.amazonaws.com","cloudformation.amazonaws.com","datapipeline.amazonaws.com","codebuild.amazonaws.com","sagemaker.amazonaws.com"]}}`), arn)...)
	}
	return out
}

// inline adds an inline policy.
func inline(kind, name, pol, doc string) []stmt {
	return q(`UPDATE iam_`+kind+` SET inline_policies = json_insert(coalesce(inline_policies, '[]'), '$[#]', json_object('PolicyName', ?, 'PolicyDocument', json(?))) WHERE name = ?`, pol, doc, name)
}

// attached makes a customer policy with these versions, the first one the
// default, and attaches it.
func attached(kind, name, pol string, versions ...string) []stmt {
	arn := account + "policy/" + pol
	out := q(`INSERT INTO iam_policy VALUES (?, ?, ?)`, arn, pol, versions[0])
	for i, doc := range versions {
		out = append(out, q(`INSERT INTO iam_policy_version VALUES (?, ?, ?, ?)`, arn, fmt.Sprintf("v%d", i+1), i == 0, doc)...)
	}
	return append(out, q(`UPDATE iam_`+kind+` SET attached_policy_arns = json_insert(coalesce(attached_policy_arns, '[]'), '$[#]', ?) WHERE name = ?`, arn, name)...)
}

// accountOf is an account with me and, of each kind of target, a strong one with
// full access and a harmless one. A user me is in the group keys, and me has a
// policy whose other version is strong, and one whose other version is harmless.
func accountOf(kind string, stmts []string) []stmt {
	out := slices.Concat(q(`DELETE FROM iam_user`), q(`DELETE FROM iam_role`), q(`DELETE FROM iam_group`), q(`DELETE FROM iam_policy`), q(`DELETE FROM iam_policy_version`))
	for _, k := range []string{"user", "role", "group"} {
		out = slices.Concat(out, add(k, "strong", policy(allow("*", "*"))), add(k, "harmless", policy(allow("*", list))))
	}
	out = slices.Concat(out, add("group", "keys", policy(allow("*", list))), add(kind, "me", policy(append(stmts, allow("*", list))...)),
		attached(kind, "me", "strong", policy(allow("*", list)), policy(allow("*", "*"))),
		attached(kind, "me", "harmless", policy(allow("*", list)), policy(allow(account+"user/x", list))))
	if kind == "user" {
		out = append(out, q(`UPDATE iam_user SET "groups" = ? WHERE name = 'me'`, `[{"Arn":"`+group+`","GroupName":"keys"}]`)...)
	}
	return out
}

// ways are the kinds of fix: the commands (%s is user or role), and how me has
// the action for that.
var ways = []struct {
	name, commands string
	give           func(kind, action string) []stmt
}{
	{"deny", "put-%s-policy", func(k, a string) []stmt { return attached(k, "me", "p", policy(allow("*", a+"*"))) }},
	{"detach", "detach-%s-policy", func(k, a string) []stmt { return attached(k, "me", "p", policy(allow("*", a))) }},
	{"new version", "create-policy-version", func(k, a string) []stmt { return attached(k, "me", "p", policy(allow("*", a, list))) }},
	{"new version, 5 already", "delete-policy-version create-policy-version", func(k, a string) []stmt {
		old := policy(allow("*", list))
		return attached(k, "me", "p", policy(allow("*", a, list)), old, old, old, old)
	}},
	{"edit inline", "put-%s-policy", func(k, a string) []stmt { return inline(k, "me", "p", policy(allow("*", a, list))) }},
	{"delete inline", "delete-%s-policy", func(k, a string) []stmt { return inline(k, "me", "p", policy(allow("*", a))) }},
	{"detach from group", "detach-group-policy", func(_, a string) []stmt { return attached("group", "keys", "p", policy(allow("*", a))) }},
	{"edit inline of group", "put-group-policy", func(_, a string) []stmt { return inline("group", "keys", "p", policy(allow("*", a, list))) }},
	{"delete inline of group", "delete-group-policy", func(_, a string) []stmt { return inline("group", "keys", "p", policy(allow("*", a))) }},
}

// powers let me do almost anything, so also remove a Deny of its own that doesn't
// protect itself. covers says whether one allows the action too: then a fix also
// needs a Deny.
var powers = []struct {
	name   string
	stmts  []string
	covers func(action string) bool
}{
	{"iam:*", []string{allow("*", "iam:*")}, func(a string) bool { return strings.HasPrefix(a, "iam:") }},
	{"all but a few", []string{`{"Effect":"Allow","NotAction":["s3:DeleteBucket","ec2:TerminateInstances"],"Resource":"*"}`}, func(string) bool { return true }},
	{"all, and a Deny", []string{allow("*", "*"), `{"Effect":"Deny","Action":["s3:DeleteBucket","ec2:TerminateInstances"],"Resource":"*"}`}, func(string) bool { return true }},
}

// split is the action that a fix of the path blocks, and the path's other ones.
func split(p tiam.Path) (string, []string) {
	i := max(0, slices.Index(p.Actions, "iam:PassRole"))
	return p.Actions[i], slices.Delete(slices.Clone(p.Actions), i, i+1)
}

// targetKind is what a path that compares its target takes over.
var targetKind = map[string]string{"other_user": "user", "group": "group", "role": "role", "service_role": "role", "trusting_role": "role"}

// round is one finding of me, its fix and a new snapshot.
type round struct {
	name, me, control, action, commands string
	edits                               []stmt
	second                              *tiam.Path // the path to twin, nil without one
	twin                                string
	power                               string // the name of what else me may do, "" without it
	before, after                       view
}

// view is what transform says of me: its asset for Stave, and its evidence.
type view struct {
	document map[string]any
	asset    map[string]any
	targets  map[string][]string // control -> what its open path reaches, empty for a resource of another service
}

func look(t *testing.T, db *sql.DB, me string) view {
	t.Helper()
	snap, err := tiam.Transform(t.Context(), db, tiam.Options{CollectedBy: account + "user/emulator"})
	if err != nil {
		t.Fatal(err)
	}
	r, err := snap.Reader()
	if err != nil {
		t.Fatal(err)
	}
	v := view{targets: map[string][]string{}}
	if err := json.NewDecoder(r).Decode(&v.document); err != nil {
		t.Fatal(err)
	}
	for _, a := range v.document["assets"].([]any) {
		if a := a.(map[string]any); a["id"] == me {
			v.asset = a
		}
	}
	grants, err := snap.Grants()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range grants {
		if g.AssetID == me {
			v.targets[g.Control] = append(append([]string{}, v.targets[g.Control]...), g.Targets...) // never nil
		}
	}
	return v
}

// judge is what Stave finds in each view. Stave takes most of a second to start,
// however little it reads, so it gets all views at once, as assets of one snapshot.
func judge(t *testing.T, views []view) [][]string {
	t.Helper()
	assets := []any{}
	for i, v := range views {
		v.asset["id"] = fmt.Sprint(i)
		assets = append(assets, v.asset)
	}
	doc := views[0].document
	doc["assets"] = assets
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	a, err := stave.Apply(t.Context(), stave.Config{Snapshot: bytes.NewReader(b), ControlIDPrefix: "CTL.IAM.ESCALATE.", SkipChains: true})
	if err != nil {
		t.Fatal(err)
	}
	out := make([][]string, len(views))
	for _, f := range a.Findings {
		var i int
		if _, err := fmt.Sscan(string(f.AssetID), &i); err != nil {
			t.Fatal(err)
		}
		out[i] = append(out[i], string(f.ControlID))
	}
	return out
}

// reports: Stave has no control for two of the paths, and one is about users only.
func reports(control, me string) bool {
	switch control {
	case "CTL.IAM.ESCALATE.ATTACHUSERPOLICY.ACCESSKEY.001", "CTL.IAM.ESCALATE.PUTUSERPOLICY.ACCESSKEY.001":
		return false
	case "CTL.IAM.ESCALATE.ADDUSERTOGROUP.001":
		return strings.Contains(me, ":user/")
	}
	return true
}

// denied: the inline policies of the user, role or group arn deny the action.
func denied(t *testing.T, db *sql.DB, arn, action string) bool {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM (SELECT arn, inline_policies FROM iam_user UNION ALL SELECT arn, inline_policies FROM iam_role UNION ALL SELECT arn, inline_policies FROM iam_group) i,
		json_each(i.inline_policies) l, json_each(l.value, '$.PolicyDocument.Statement') s
		WHERE i.arn = ? AND s.value ->> 'Effect' = 'Deny' AND s.value ->> 'Action' = ?`, arn, action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// rounds are every path with every kind of fix, and the same with a twin.
func rounds(t *testing.T) []*round {
	paths, err := tiam.Paths()
	if err != nil {
		t.Fatal(err)
	}
	var out []*round
	for _, p := range paths {
		action, rest := split(p)
		controls := []string{p.Control}
		if p.Also != nil {
			controls = append(controls, p.Also.Control)
		}
		for _, kind := range []string{"user", "role"} {
			if kind == "role" && (p.Target == "own_user" || p.Target == "own_group") {
				continue
			}
			for _, w := range ways {
				if kind == "role" && strings.Contains(w.name, "group") || action == "sts:AssumeRole" && w.name != "deny" {
					continue
				}
				// one makes the round, with what else me may do and more in the snapshot
				one := func(name, control string, may []string, edits ...[]stmt) *round {
					if len(rest) > 0 {
						may = append(may, allow("*", rest...))
					}
					if p.PathfindingID == "iam-005" || p.PathfindingID == "iam-009" { // me changes a role, and can use this one
						edits = append(edits, q(`UPDATE iam_role SET assume_role_policy = ? WHERE name = 'harmless'`,
							policy(`{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"`+account+kind+`/me"}}`)))
					}
					r := &round{name: fmt.Sprintf("%s, %s, %s%s", p.PathfindingID, kind, w.name, name), me: account + kind + "/me", control: control, action: action,
						commands: strings.ReplaceAll(w.commands, "%s", kind), edits: slices.Concat(accountOf(kind, may), w.give(kind, action), slices.Concat(edits...))}
					out = append(out, r)
					return r
				}
				for _, c := range controls {
					one(", "+c, c, nil)
				}
				for _, power := range powers {
					r := one(", "+power.name, p.Control, slices.Clone(power.stmts))
					if r.power = power.name; power.covers(action) && w.name != "deny" {
						r.commands = "put-" + kind + "-policy " + r.commands
					}
				}
				if p.Compare && w.name == "deny" { // strong has a Deny that me can remove
					k := targetKind[p.Target]
					one(", strong behind a Deny", p.Control, []string{allow(account+k+"/strong", "iam:Delete"+strings.ToUpper(k[:1])+k[1:]+"Policy")},
						inline(k, "strong", "block", policy(`{"Effect":"Deny","Action":"*","Resource":"*"}`)))
				}
				// twin may do what me may do on this path. A role to assume is tried with every
				// path and with every kind of fix, each other way to a twin with one path.
				for i, s := range paths {
					block, others := split(s)
					first, assumed := p.PathfindingID == "iam-002", s.PathfindingID == "sts-001"
					if !s.Compare || block == action || kind == "role" && s.Target == "group" ||
						!first && !assumed || !(first && assumed) && w.name != "deny" && w.name != "edit inline" {
						continue
					}
					k := targetKind[s.Target]
					twin, may := account+k+"/twin", []string{}
					if len(others) > 0 {
						may = append(may, allow("*", others...))
					}
					r := one(", then "+s.PathfindingID, p.Control, append(may, allow(twin, block)), add(k, "twin", policy(allow("*", append(slices.Clone(p.Actions), list)...))))
					r.second, r.twin = &paths[i], twin
				}
			}
		}
	}
	return out
}

// One round is enough: with the fix in a new snapshot, transform and Stave no
// longer have the finding, though a harmless target is left. Another finding is
// there only with a twin, and then the attack still works.
func TestOneRound(t *testing.T) {
	all := rounds(t)
	const shards = 8
	t.Run("apply", func(t *testing.T) { // returns when every parallel subtest has
		for shard := range shards {
			t.Run(fmt.Sprint(shard), func(t *testing.T) {
				t.Parallel()
				db := snapshot(t, q(`PRAGMA synchronous = OFF`), q(`PRAGMA journal_mode = MEMORY`)) // a copy to throw away
				for i := shard; i < len(all); i += shards {
					r := all[i]
					for _, e := range r.edits {
						if _, err := db.Exec(e.sql, e.args...); err != nil {
							t.Fatalf("%s: %s: %v", r.name, e.sql, err)
						}
					}
					r.before = look(t, db, r.me)
					fix := remedy(t, db, finding(r.me, r.control))
					var steps []string
					for _, c := range fix.Commands {
						steps = append(steps, strings.Fields(c)[2])
					}
					if got := strings.Join(steps, " "); got != r.commands {
						t.Fatalf("%s: commands %q, want %q: %s", r.name, got, r.commands, fix.Details)
					}
					run(t, db, fix.Commands)
					r.after = look(t, db, r.me)
					if r.before.targets[r.control] == nil || r.after.targets[r.control] != nil {
						t.Errorf("%s: transform has it before: %q, after: %q", r.name, r.before.targets[r.control], r.after.targets[r.control])
					}
					if !strings.Contains(fix.Details, otherWays) {
						t.Errorf("%s: Details doesn't say that another way may stay open: %s", r.name, fix.Details)
					}
					if r.second == nil || r.after.targets[r.second.Control] == nil {
						continue
					}
					// the way in is real: me may still take over the twin, and nothing stops the twin
					block, _ := split(*r.second)
					if got := r.after.targets[r.second.Control]; !slices.Contains(got, r.twin) || slices.Contains(got, strings.Replace(r.twin, "twin", "harmless", 1)) ||
						denied(t, db, r.me, block) || denied(t, db, r.twin, r.action) || targetKind[r.second.Target] == "group" && denied(t, db, r.me, r.action) {
						t.Errorf("%s: a new finding on %q, which gives nothing", r.name, got)
					}
				}
			})
		}
	})
	if t.Failed() {
		return
	}
	var views []view
	for _, r := range all {
		views = append(views, r.before, r.after)
	}
	found, opened := judge(t, views), map[string]int{}
	others := map[string]map[string]bool{} // by power: the other findings that a round leaves
	for i, r := range all {
		before, after := found[2*i], found[2*i+1]
		if slices.Contains(before, r.control) != reports(r.control, r.me) || slices.Contains(after, r.control) {
			t.Errorf("%s: Stave has before %q, after %q", r.name, before, after)
		}
		// who joins a group keeps its own Deny, so the twin group gives nothing then
		open := r.second != nil && !(r.second.Target == "group" && strings.Contains(r.name, ", deny"))
		if open {
			opened[r.second.PathfindingID]++
			if !slices.Contains(after, r.second.Control) {
				t.Errorf("%s: no finding for the way that stays open: %q", r.name, after)
			}
		}
		for _, c := range after {
			if r.power != "" {
				key := strings.Split(r.me, ":")[5][:4] + " with " + r.power
				if others[key] == nil {
					others[key] = map[string]bool{}
				}
				others[key][c] = true
			}
			if !slices.Contains(before, c) && !(open && c == r.second.Control) {
				t.Errorf("%s: new finding %s", r.name, c)
			}
		}
	}
	t.Logf("%d rounds; a second way in, by its path: %v", len(all), opened)
	for key, controls := range others { // each was there before: see TestEveryFindingInOneRound
		t.Logf("%s: other findings that stay open: %q", key, slices.Sorted(maps.Keys(controls)))
	}
}

// Who may do almost anything has a finding for almost every control. Each has its
// own Deny, and all of them together leave none open. A user has no room for all:
// AWS refuses the rest, Before warned of each, and only those findings stay open.
func TestEveryFindingInOneRound(t *testing.T) {
	for _, kind := range []string{"user", "role"} {
		for _, power := range powers {
			t.Run(kind+" with "+power.name, func(t *testing.T) {
				t.Parallel()
				db := snapshot(t, accountOf(kind, power.stmts))
				me := account + kind + "/me"
				found, _ := evident(t, db)
				found = slices.DeleteFunc(found, func(f stave.Finding) bool { return string(f.AssetID) != me })
				fixes, err := Remediate(t.Context(), db, found)
				if err != nil {
					t.Fatal(err)
				}
				var refused []string
				for _, fix := range fixes {
					if len(fix.Commands) != 1 {
						t.Fatalf("%s: want one Deny: %q", fix.Control, fix.Commands)
					}
					if err := apply(db, fix.Commands[0]); err != nil && kind == "user" && strings.HasPrefix(err.Error(), "LimitExceeded: ") {
						if refused = append(refused, fix.Control); !warned(fix) {
							t.Errorf("%s: AWS refuses it, and Before doesn't say so: %q", fix.Control, fix.Before)
						}
					} else if err != nil {
						t.Fatalf("%s\n  %v", fix.Commands[0], err)
					}
				}
				for control := range look(t, db, me).targets {
					if !slices.Contains(refused, control) {
						t.Errorf("%s is still open after its fix", control)
					}
				}
				t.Logf("%d findings, no room for the Deny of %d", len(found), len(refused))
			})
		}
	}
}
