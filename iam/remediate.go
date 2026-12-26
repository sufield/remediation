// Package iam turns one IAM escalation finding into the AWS CLI commands
// that close it. It never calls AWS and never runs anything: an engineer
// reads the commands and runs them by hand.
package iam

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	tiam "github.com/sufield/transform/iam"
)

// Fix is the remedy for one finding.
type Fix struct {
	Principal string
	Control   string
	Summary   string   // one plain sentence: what changes
	Commands  []string // run in this order
	Undo      []string // puts the old access back
	Affects   []string // other users, roles and groups this changes
	Warnings  []string // what to check before running
}

// ErrNoFix means there is no safe command for this case; the error says why.
var ErrNoFix = errors.New("no safe fix")

func noFix(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrNoFix}, a...)...)
}

// Remediate returns the fix for one finding: a principal and a control.
// grants are transform's evidence for that finding.
func Remediate(ctx context.Context, db *sql.DB, grants []tiam.ControlGrant) (Fix, error) {
	if len(grants) == 0 {
		return Fix{}, noFix("no grants: nothing says what opened the path")
	}
	fix := Fix{Principal: grants[0].AssetID, Control: grants[0].Control}
	for _, g := range grants {
		if g.AssetID != fix.Principal || g.Control != fix.Control {
			return Fix{}, fmt.Errorf("grants are for more than one finding: %s %s and %s %s", fix.Principal, fix.Control, g.AssetID, g.Control)
		}
	}
	meta, err := tiam.CheckSchema(ctx, db)
	if err != nil {
		return Fix{}, err
	}
	paths, err := tiam.Paths()
	if err != nil {
		return Fix{}, err
	}
	actions := toBlock(paths, fix.Control, grants)
	if len(actions) == 0 {
		return Fix{}, noFix("the grants open no path of %s", fix.Control)
	}
	r := &remedy{ctx: ctx, db: db, fix: &fix, captured: meta.CapturedAt, docs: map[string]*doc{}, deny: map[string][]string{}}
	if slices.ContainsFunc(actions, func(a string) bool { return strings.EqualFold(a, "iam:PassRole") }) {
		r.warn(fmt.Sprintf("If %s really needs to pass a role, limit the Resource of its iam:PassRole to that role instead of blocking iam:PassRole.", fix.Principal))
	}
	if err := r.loadPrincipal(); err != nil {
		return Fix{}, err
	}
	for _, a := range actions {
		for _, g := range grants {
			if action, _ := grantAction(g.Grant); strings.EqualFold(action, a) {
				if err := r.block(a, g.Grant); err != nil {
					return Fix{}, err
				}
			}
		}
	}
	if err := r.render(); err != nil {
		return Fix{}, err
	}
	fix.Summary = r.summary()
	slices.Reverse(fix.Undo)
	slices.Sort(fix.Affects)
	fix.Affects = slices.DeleteFunc(slices.Compact(fix.Affects), func(a string) bool { return a == fix.Principal })
	if len(fix.Affects) > 0 {
		fix.Warnings = append(fix.Warnings, fmt.Sprintf("This also changes access for %s in Affects: check that each still has what it needs.", others(len(fix.Affects))))
	}
	return fix, nil
}

// toBlock picks, for each path of control that grants opens, the action to
// block: iam:PassRole if the path uses it, else its first action.
func toBlock(paths []tiam.Path, control string, grants []tiam.ControlGrant) []string {
	var out []string
	for _, p := range paths {
		if p.Control != control && (p.Also == nil || p.Also.Control != control) {
			continue
		}
		open := !slices.ContainsFunc(p.Actions, func(a string) bool {
			return !slices.ContainsFunc(grants, func(g tiam.ControlGrant) bool {
				action, _ := grantAction(g.Grant)
				return strings.EqualFold(action, a)
			})
		})
		if !open {
			continue
		}
		pick := p.Actions[0]
		if i := slices.IndexFunc(p.Actions, func(a string) bool { return strings.EqualFold(a, "iam:PassRole") }); i >= 0 {
			pick = p.Actions[i]
		}
		if !slices.ContainsFunc(out, func(a string) bool { return strings.EqualFold(a, pick) }) {
			out = append(out, pick)
		}
	}
	return out
}

// grantAction is the action a grant allows, and whether NotAction allows it.
func grantAction(g tiam.Grant) (string, bool) {
	a, cut := strings.CutSuffix(g.Action, " (NotAction)")
	return a, cut
}

// remedy collects what to change, then renders it as commands.
type remedy struct {
	ctx      context.Context
	db       *sql.DB
	fix      *Fix
	captured string // the snapshot's capture time
	changes  []change
	kind     string // the principal's kind: user or role
	name     string
	// the principal's attached policy ARNs, groups and inline policy names
	attached, groups, inline []string
	docs                     map[string]*doc     // policy source -> its document and edits
	order                    []string            // policy sources, first seen first
	deny                     map[string][]string // action -> resources to deny it on
	denied                   []string            // actions in deny, first seen first
}

// change is one change in plain words, for the summary. sole is how to say
// it when it is the only change: it then removes the only policy that
// allows the action.
type change struct{ text, sole string }

// doc is one policy document: its statements as raw JSON, and which
// statements lose which actions.
type doc struct {
	top    map[string]json.RawMessage
	stmts  []map[string]json.RawMessage
	orig   json.RawMessage
	remove map[int][]string
}

func (r *remedy) loadPrincipal() error {
	kind, err := kindOf(r.fix.Principal)
	if err != nil {
		return err
	}
	if kind != "user" && kind != "role" {
		return noFix("%s is not a user or role", r.fix.Principal)
	}
	r.kind = kind
	groups := "NULL"
	if kind == "user" {
		groups = `"groups"`
	}
	var attached, inline, grp sql.NullString
	err = r.db.QueryRowContext(r.ctx, `SELECT name, attached_policy_arns, inline_policies, `+groups+` FROM iam_`+kind+` WHERE arn = ?`, r.fix.Principal).
		Scan(&r.name, &attached, &inline, &grp)
	if errors.Is(err, sql.ErrNoRows) {
		return noFix("%s is not in the snapshot", r.fix.Principal)
	} else if err != nil {
		return err
	}
	if err := unmarshalList(attached, &r.attached); err != nil {
		return err
	}
	var pols []struct{ PolicyName string }
	if err := unmarshalList(inline, &pols); err != nil {
		return err
	}
	for _, p := range pols {
		r.inline = append(r.inline, p.PolicyName)
	}
	var gs []struct{ Arn string }
	if err := unmarshalList(grp, &gs); err != nil {
		return err
	}
	for _, g := range gs {
		r.groups = append(r.groups, g.Arn)
	}
	return nil
}

// block chooses, for one grant of action, the first row of the table that
// applies: edit the policy that names the action, or deny it on the principal.
func (r *remedy) block(action string, g tiam.Grant) error {
	_, notAction := grantAction(g)
	switch {
	case strings.HasPrefix(g.Policy, "trust:"):
		if len(g.Targets) == 0 {
			return noFix("trust grant %s names no role", g.Policy)
		}
		r.addDeny(action, g.Targets...)
		r.warn(fmt.Sprintf("If %s really needs to assume %s, this fix is wrong for it: review that role's own access instead.", r.fix.Principal, strings.Join(g.Targets, ", ")))
		return nil
	case notAction, strings.HasPrefix(g.Policy, "arn:aws:iam::aws:policy/"):
		r.addDeny(action, "*")
		return nil
	}
	d, err := r.load(g.Policy)
	if err != nil {
		return err
	}
	i, err := d.statement(g.Statement, action, g.Policy)
	if err != nil {
		return err
	}
	acts := stringList(d.stmts[i]["Action"])
	switch {
	case slices.ContainsFunc(acts, func(a string) bool { return wildcard(a, action) }):
		r.addDeny(action, "*") // the wildcard would still grant it if only the name were removed
	case slices.ContainsFunc(acts, func(a string) bool { return strings.EqualFold(a, action) }):
		d.remove[i] = append(d.remove[i], action)
	default:
		return noFix("statement %s of %s does not grant %s", g.Statement, g.Policy, action)
	}
	return nil
}

func (r *remedy) addDeny(action string, resources ...string) {
	if _, ok := r.deny[action]; !ok {
		r.denied = append(r.denied, action)
	}
	r.deny[action] = append(r.deny[action], resources...)
}

// load reads a policy document by transform's name for it: a managed policy
// ARN or inline:<owner ARN>:<policy name>.
func (r *remedy) load(source string) (*doc, error) {
	if d, ok := r.docs[source]; ok {
		return d, nil
	}
	var text sql.NullString
	if owner, name, ok := inlineSource(source); ok {
		kind, err := kindOf(owner)
		if err != nil {
			return nil, err
		}
		err = r.db.QueryRowContext(r.ctx, `SELECT json_extract(i.value, '$.PolicyDocument') FROM iam_`+kind+` o, json_each(o.inline_policies) i
			WHERE o.arn = ? AND json_extract(i.value, '$.PolicyName') = ?`, owner, name).Scan(&text)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	} else if err := r.db.QueryRowContext(r.ctx, `SELECT policy FROM iam_policy WHERE arn = ?`, source).Scan(&text); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if !text.Valid {
		return nil, noFix("policy %s is not in the snapshot", source)
	}
	d := &doc{orig: json.RawMessage(text.String), remove: map[int][]string{}}
	if err := json.Unmarshal(d.orig, &d.top); err != nil {
		return nil, fmt.Errorf("policy %s: %w", source, err)
	}
	st := bytes.TrimSpace(d.top["Statement"])
	if len(st) > 0 && st[0] == '{' {
		st = append(append([]byte{'['}, st...), ']')
	}
	if err := json.Unmarshal(st, &d.stmts); err != nil {
		return nil, fmt.Errorf("policy %s: Statement: %w", source, err)
	}
	r.docs[source] = d
	r.order = append(r.order, source)
	return d, nil
}

// statement finds the statement transform names id: "#<index>" or its Sid.
// A repeated Sid is settled by which statements could grant action at all;
// if that leaves more than one, there is no fix: never guess.
func (d *doc) statement(id, action, source string) (int, error) {
	if n, ok := strings.CutPrefix(id, "#"); ok {
		i, err := strconv.Atoi(n)
		if err != nil || i < 0 || i >= len(d.stmts) || sid(d.stmts[i]) != "" {
			return 0, noFix("policy %s has no statement %s", source, id)
		}
		return i, nil
	}
	var hits, could []int
	for i, s := range d.stmts {
		if sid(s) != id {
			continue
		}
		hits = append(hits, i)
		var effect string
		json.Unmarshal(s["Effect"], &effect)
		acts := stringList(s["Action"])
		if strings.EqualFold(effect, "Allow") && (s["NotAction"] != nil || slices.ContainsFunc(acts, func(a string) bool {
			return strings.EqualFold(a, action) || wildcard(a, action)
		})) {
			could = append(could, i)
		}
	}
	switch {
	case len(hits) == 1:
		return hits[0], nil
	case len(could) == 1:
		return could[0], nil
	}
	return 0, noFix("policy %s: %d statements have Sid %q and %d could grant %s, so which one does is unclear", source, len(hits), id, len(could), action)
}

// render turns the collected changes into commands, undo commands,
// Affects and warnings.
func (r *remedy) render() error {
	if len(r.denied) > 0 {
		if err := r.renderDeny(); err != nil {
			return err
		}
	}
	for _, source := range r.order {
		d := r.docs[source]
		if len(d.remove) == 0 {
			continue
		}
		left := d.edited()
		var err error
		if owner, name, ok := inlineSource(source); ok {
			err = r.renderInline(owner, name, d, left)
		} else {
			err = r.renderManaged(source, d, left)
		}
		if err != nil {
			return err
		}
	}
	if len(r.fix.Commands) == 0 {
		return noFix("the grants name no policy this library can change")
	}
	return nil
}

func (r *remedy) renderDeny() error {
	name := "remediation-" + safeName(r.fix.Control)
	for n := 2; slices.Contains(r.inline, name); n++ {
		name = "remediation-" + safeName(r.fix.Control) + "-" + strconv.Itoa(n)
	}
	var stmts []map[string]any
	for _, a := range r.denied {
		res := r.deny[a]
		if slices.Contains(res, "*") {
			res = []string{"*"}
		}
		slices.Sort(res)
		var resource any = slices.Compact(res)
		if len(res) == 1 {
			resource = res[0]
		}
		stmts = append(stmts, map[string]any{"Effect": "Deny", "Action": a, "Resource": resource})
	}
	doc, err := marshal(map[string]any{"Version": "2012-10-17", "Statement": stmts})
	if err != nil {
		return err
	}
	var what []string
	for _, a := range r.denied {
		if res := r.deny[a]; slices.Contains(res, "*") {
			what = append(what, a)
		} else {
			what = append(what, a+" on "+strings.Join(mapList(res, kindAndName), ", "))
		}
	}
	r.changes = append(r.changes, change{text: "adds an inline policy that denies it " + strings.Join(what, " and ")})
	who := fmt.Sprintf("--%s-name %s --policy-name %s", r.kind, quote(r.name), quote(name))
	r.add(fmt.Sprintf("aws iam put-%s-policy %s --policy-document %s", r.kind, who, quote(doc)),
		fmt.Sprintf("aws iam delete-%s-policy %s", r.kind, who))
	return nil
}

func (r *remedy) renderInline(owner, name string, d *doc, left []map[string]json.RawMessage) error {
	kind, err := kindOf(owner)
	if err != nil {
		return err
	}
	var ownerName string
	if err := r.db.QueryRowContext(r.ctx, `SELECT name FROM iam_`+kind+` WHERE arn = ?`, owner).Scan(&ownerName); err != nil {
		return fmt.Errorf("%s: %w", owner, err)
	}
	orig, err := compact(d.orig)
	if err != nil {
		return err
	}
	who := fmt.Sprintf("--%s-name %s --policy-name %s", kind, quote(ownerName), quote(name))
	undo := fmt.Sprintf("aws iam put-%s-policy %s --policy-document %s", kind, who, quote(orig))
	of := ""
	if kind == "group" {
		of = " of group " + ownerName
	}
	r.stale(fmt.Sprintf("inline policy %s of %s %s", name, kind, ownerName), fmt.Sprintf("aws iam get-%s-policy %s", kind, who), "See the current document")
	if len(left) == 0 {
		r.changes = append(r.changes, change{"deletes inline policy " + name + of, "deletes inline policy " + name + of + ", the only policy that allows it"})
		r.add(fmt.Sprintf("aws iam delete-%s-policy %s", kind, who), undo)
	} else {
		r.changes = append(r.changes, change{text: fmt.Sprintf("removes %s from inline policy %s%s", strings.Join(d.actions(), " and "), name, of)})
		doc, err := d.marshal(left)
		if err != nil {
			return err
		}
		r.add(fmt.Sprintf("aws iam put-%s-policy %s --policy-document %s", kind, who, quote(doc)), undo)
	}
	if kind == "group" {
		return r.affectGroup(owner)
	}
	return nil
}

func (r *remedy) renderManaged(arn string, d *doc, left []map[string]json.RawMessage) error {
	if len(left) == 0 {
		return r.detach(arn)
	}
	type version struct {
		id  string
		def bool
	}
	var vs []version
	err := query(r.ctx, r.db, `SELECT version_id, is_default FROM iam_policy_version WHERE policy_arn = ?`, func(rows *sql.Rows) error {
		var v version
		err := rows.Scan(&v.id, &v.def)
		vs = append(vs, v)
		return err
	}, arn)
	if err != nil {
		return err
	}
	num := func(v version) int { n, _ := strconv.Atoi(strings.TrimPrefix(v.id, "v")); return n }
	slices.SortFunc(vs, func(a, b version) int { return cmp.Compare(num(a), num(b)) })
	def := slices.IndexFunc(vs, func(v version) bool { return v.def })
	if def < 0 {
		return noFix("policy %s has no default version in the snapshot, so Undo could not restore it", arn)
	}
	if len(vs) >= 5 {
		old := vs[slices.IndexFunc(vs, func(v version) bool { return !v.def })]
		r.add(fmt.Sprintf("aws iam delete-policy-version --policy-arn %s --version-id %s", quote(arn), quote(old.id)), "")
		r.warn(fmt.Sprintf("%s already has 5 versions: the first command deletes version %s, which cannot be undone.", arn, old.id))
	}
	doc, err := d.marshal(left)
	if err != nil {
		return err
	}
	r.stale(fmt.Sprintf("version %s of policy %s", vs[def].id, arn), "aws iam get-policy --policy-arn "+quote(arn), "Check the current default version")
	r.changes = append(r.changes, change{text: fmt.Sprintf("removes %s from policy %s, as a new default version", strings.Join(d.actions(), " and "), shortName(arn))})
	r.add(fmt.Sprintf("aws iam create-policy-version --policy-arn %s --policy-document %s --set-as-default", quote(arn), quote(doc)),
		fmt.Sprintf("aws iam set-default-policy-version --policy-arn %s --version-id %s", quote(arn), quote(vs[def].id)))
	holders, err := r.holders(arn, nil)
	r.fix.Affects = append(r.fix.Affects, holders...)
	return err
}

// holders lists everyone a managed policy is attached to, and the members of
// its groups, leaving out the groups in skip.
func (r *remedy) holders(arn string, skip []string) ([]string, error) {
	var out []string
	err := query(r.ctx, r.db, `
SELECT arn FROM iam_user, json_each(attached_policy_arns) a WHERE a.value = ?1
UNION SELECT arn FROM iam_role, json_each(attached_policy_arns) a WHERE a.value = ?1
UNION SELECT arn FROM iam_group, json_each(attached_policy_arns) a WHERE a.value = ?1 AND arn NOT IN (SELECT value FROM json_each(?2))
UNION SELECT u.arn FROM iam_user u, json_each(u."groups") g, iam_group gr, json_each(gr.attached_policy_arns) a
 WHERE json_extract(g.value, '$.Arn') = gr.arn AND a.value = ?1 AND gr.arn NOT IN (SELECT value FROM json_each(?2))
ORDER BY 1`, func(rows *sql.Rows) error {
		var a string
		err := rows.Scan(&a)
		out = append(out, a)
		return err
	}, arn, jsonList(skip))
	return out, err
}

// detach removes a managed policy from the principal and from each of its
// groups that has it.
func (r *remedy) detach(arn string) error {
	if slices.Contains(r.attached, arn) {
		who := fmt.Sprintf("--%s-name %s --policy-arn %s", r.kind, quote(r.name), quote(arn))
		r.add("aws iam detach-"+r.kind+"-policy "+who, "aws iam attach-"+r.kind+"-policy "+who)
		r.changes = append(r.changes, change{"detaches " + shortName(arn), "detaches " + shortName(arn) + ", the only policy that allows it"})
	}
	var detached []string
	found := slices.Contains(r.attached, arn)
	for _, g := range r.groups {
		var name string
		err := r.db.QueryRowContext(r.ctx, `SELECT name FROM iam_group g, json_each(g.attached_policy_arns) a WHERE g.arn = ? AND a.value = ?`, g, arn).Scan(&name)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		} else if err != nil {
			return err
		}
		found = true
		detached = append(detached, g)
		who := fmt.Sprintf("--group-name %s --policy-arn %s", quote(name), quote(arn))
		r.add("aws iam detach-group-policy "+who, "aws iam attach-group-policy "+who)
		text := "detaches " + shortName(arn) + " from group " + name
		r.changes = append(r.changes, change{text, text + ", the only policy that allows it"})
		if err := r.affectGroup(g); err != nil {
			return err
		}
	}
	if !found {
		return noFix("policy %s is not attached to %s or its groups", arn, r.fix.Principal)
	}
	keep, err := r.holders(arn, detached)
	if keep = slices.DeleteFunc(keep, func(a string) bool { return a == r.fix.Principal }); err == nil && len(keep) > 0 {
		r.warn(fmt.Sprintf("Policy %s stays attached to %s: they keep this access and may have their own finding.", shortName(arn), strings.Join(mapList(keep, kindAndName), ", ")))
	}
	return err
}

// affectGroup adds a group and all its members to Affects.
func (r *remedy) affectGroup(group string) error {
	r.fix.Affects = append(r.fix.Affects, group)
	return query(r.ctx, r.db, `SELECT u.arn FROM iam_user u, json_each(u."groups") g WHERE json_extract(g.value, '$.Arn') = ?`, func(rows *sql.Rows) error {
		var a string
		err := rows.Scan(&a)
		r.fix.Affects = append(r.fix.Affects, a)
		return err
	}, group)
}

// add appends a command and the command that undoes it ("" for none).
func (r *remedy) add(cmd, undo string) {
	r.fix.Commands = append(r.fix.Commands, cmd)
	if undo != "" {
		r.fix.Undo = append(r.fix.Undo, undo)
	}
}

func (r *remedy) warn(w string) {
	if !slices.Contains(r.fix.Warnings, w) {
		r.fix.Warnings = append(r.fix.Warnings, w)
	}
}

// edited returns the statements with the actions removed; a statement left
// with no action is dropped. Every other key is kept as it was.
func (d *doc) edited() []map[string]json.RawMessage {
	var out []map[string]json.RawMessage
	for i, s := range d.stmts {
		gone := d.remove[i]
		if len(gone) == 0 {
			out = append(out, s)
			continue
		}
		acts := slices.DeleteFunc(stringList(s["Action"]), func(a string) bool {
			return slices.ContainsFunc(gone, func(g string) bool { return strings.EqualFold(a, g) })
		})
		if len(acts) == 0 {
			continue
		}
		c := maps.Clone(s)
		c["Action"], _ = json.Marshal(acts)
		out = append(out, c)
	}
	return out
}

func (d *doc) marshal(stmts []map[string]json.RawMessage) (string, error) {
	top := map[string]any{}
	for k, v := range d.top {
		top[k] = v // any, not RawMessage: Statement gets a new type
	}
	top["Statement"] = stmts
	return marshal(top)
}

// marshal writes compact JSON without HTML escaping.
func marshal(v any) (string, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSpace(b.String()), nil
}

func compact(raw json.RawMessage) (string, error) {
	var b bytes.Buffer
	err := json.Compact(&b, raw)
	return b.String(), err
}

// quote makes s one bash or zsh word.
func quote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+=,.@:/-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// safeName keeps only the characters IAM allows in a policy name.
func safeName(s string) string {
	return strings.Map(func(c rune) rune {
		if strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+=,.@-", c) {
			return c
		}
		return '-'
	}, s)
}

// kindOf is user, role or group, from an IAM ARN.
func kindOf(arn string) (string, error) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[2] != "iam" {
		return "", fmt.Errorf("%q is not an IAM ARN", arn)
	}
	kind, _, _ := strings.Cut(parts[5], "/")
	return kind, nil
}

// inlineSource splits inline:<owner ARN>:<policy name>. Policy names cannot
// contain a colon, so the last one ends the owner ARN.
func inlineSource(source string) (owner, name string, ok bool) {
	rest, ok := strings.CutPrefix(source, "inline:")
	if !ok {
		return "", "", false
	}
	i := strings.LastIndex(rest, ":")
	return rest[:i], rest[i+1:], i > 0
}

func sid(s map[string]json.RawMessage) string {
	var id string
	json.Unmarshal(s["Sid"], &id)
	return id
}

// stringList reads a policy field that is one string or a list of them.
func stringList(raw json.RawMessage) []string {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}
	}
	var many []string
	json.Unmarshal(raw, &many)
	return many
}

func unmarshalList(s sql.NullString, v any) error {
	if !s.Valid || s.String == "" {
		return nil
	}
	return json.Unmarshal([]byte(s.String), v)
}

func query(ctx context.Context, db *sql.DB, q string, row func(*sql.Rows) error, args ...any) error {
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := row(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// summary says in plain words what the principal could do and what the fix
// changes.
func (r *remedy) summary() string {
	who := strings.ToUpper(r.kind[:1]) + r.kind[1:] + " " + r.name
	what := r.changes[0].sole
	if len(r.changes) > 1 || what == "" {
		what = strings.Join(mapList(r.changes, func(c change) string { return c.text }), ", and ")
	}
	return fmt.Sprintf("%s could %s. This %s.", who, cmp.Or(could[r.fix.Control], "gain more access"), what)
}

// stale warns that the fix was made from what the snapshot captured.
func (r *remedy) stale(what, show, verb string) {
	r.warn(fmt.Sprintf("This fix was made from %s, as captured at %s. %s with `%s`: if it has changed since then, take a new snapshot instead of running this fix.", what, r.captured, verb, show))
}

// actions lists the actions removed from the document, first seen first.
func (d *doc) actions() []string {
	var out []string
	for _, i := range slices.Sorted(maps.Keys(d.remove)) {
		for _, a := range d.remove[i] {
			if !slices.ContainsFunc(out, func(o string) bool { return strings.EqualFold(o, a) }) {
				out = append(out, a)
			}
		}
	}
	return out
}

// wildcard reports whether pattern has a * or ? and matches action, as IAM
// matches actions: without regard to case.
func wildcard(pattern, action string) bool {
	if !strings.ContainsAny(pattern, "*?") {
		return false
	}
	ok, err := path.Match(strings.ToLower(pattern), strings.ToLower(action))
	return ok || err != nil // a pattern path.Match cannot read counts as matching: deny, never guess
}

func others(n int) string {
	if n == 1 {
		return "1 other"
	}
	return strconv.Itoa(n) + " others"
}

// shortName is the last part of an ARN: a user, role, group or policy name.
func shortName(arn string) string { return arn[strings.LastIndex(arn, "/")+1:] }

// kindAndName is "role name" for a role ARN.
func kindAndName(arn string) string {
	kind, _ := kindOf(arn)
	return kind + " " + shortName(arn)
}

func mapList[T any](in []T, f func(T) string) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = f(v)
	}
	return out
}

func jsonList(s []string) string {
	b, _ := json.Marshal(append([]string{}, s...))
	return string(b)
}

// could says, for each control in transform's catalog, what the principal
// could do. Every control has text: a test checks.
var could = map[string]string{
	ctl + "CREATEACCESSKEY.001":               "create an access key for another user and act as them",
	ctl + "CREATELOGINPROFILE.001":            "set a console password for another user and sign in as them",
	ctl + "UPDATELOGINPROFILE.001":            "reset another user's console password and sign in as them",
	ctl + "CREATEPOLICYVERSION.001":           "rewrite its own policy, or switch it back to a version that allowed more, and so give itself more access",
	ctl + "ATTACHUSERPOLICY.001":              "attach any policy, such as an administrator policy, to itself",
	ctl + "ATTACHUSERPOLICY.NOCONDITION.001":  "attach any policy to itself, with no condition limiting which one",
	ctl + "ATTACHUSERPOLICY.ACCESSKEY.001":    "attach a policy to another user and create an access key to act as them",
	ctl + "ATTACHGROUPPOLICY.001":             "attach any policy to a group it is in, and so get that policy's access",
	ctl + "ATTACHGROUPPOLICY.NOCONDITION.001": "attach any policy to a group it is in, with no condition limiting which one",
	ctl + "ATTACHROLEPOLICY.001":              "attach any policy to a role, and so give that role more access",
	ctl + "ATTACHROLEPOLICY.NOCONDITION.001":  "attach any policy to a role, with no condition limiting which one",
	ctl + "PUTUSERPOLICY.001":                 "write an inline policy on itself that allows anything",
	ctl + "PUTUSERPOLICY.NOCONDITION.001":     "write an inline policy on itself, with no condition limiting it",
	ctl + "PUTUSERPOLICY.ACCESSKEY.001":       "write an inline policy on another user and create an access key to act as them",
	ctl + "PUTGROUPPOLICY.001":                "write an inline policy on a group it is in, and so get that policy's access",
	ctl + "PUTGROUPPOLICY.NOCONDITION.001":    "write an inline policy on a group it is in, with no condition limiting it",
	ctl + "PUTROLEPOLICY.001":                 "write an inline policy on a role that allows anything",
	ctl + "PUTROLEPOLICY.NOCONDITION.001":     "write an inline policy on a role, with no condition limiting it",
	ctl + "ADDUSERTOGROUP.001":                "add itself to a group with more access",
	ctl + "UPDATETRUST.001":                   "change who may assume a role, and then assume it",
	ctl + "ASSUMEROLE.001":                    "assume another role and use that role's access",
	ctl + "PASSROLE.RUNINSTANCES.001":         "start an EC2 instance that runs as a stronger role",
	ctl + "PASSROLE.CREATEFUNCTION.001":       "create a Lambda function that runs as a stronger role, and run it",
	ctl + "PASSROLE.CREATEDEVENDPOINT.001":    "create a Glue development endpoint that runs as a stronger role",
	ctl + "PASSROLE.CREATESTACK.001":          "create a CloudFormation stack that runs as a stronger role",
	ctl + "PASSROLE.CREATEPIPELINE.001":       "create a Data Pipeline that runs as a stronger role",
	ctl + "STARTBUILD.001":                    "create and start a CodeBuild project that runs as a stronger role",
	ctl + "PASSROLE.CREATENOTEBOOK.001":       "create a SageMaker notebook that runs as a stronger role",
	ctl + "PASSROLE.CREATEPROCESSINGJOB.001":  "create a SageMaker processing job that runs as a stronger role",
	ctl + "PASSROLE.CREATETRAININGJOB.001":    "create a SageMaker training job that runs as a stronger role",
	ctl + "EDITLAMBDA.001":                    "replace the code of an existing Lambda function and run as its role",
	ctl + "UPDATEDEVENDPOINT.001":             "add its SSH key to an existing Glue development endpoint and run as its role",
	ctl + "CONFUSED.CFN.UPDATE.001":           "change an existing CloudFormation stack, which runs as the stack's role",
	ctl + "SENDSSHPUBLICKEY.001":              "push its SSH key to an existing EC2 instance and log in to it",
	ctl + "SAGEMAKER.PRESIGNEDURL.001":        "open an existing SageMaker notebook and act as its role",
	ctl + "PASSROLE.SENDCOMMAND.001":          "run commands on existing EC2 instances through Systems Manager",
	ctl + "STARTSESSION.001":                  "open a shell on existing EC2 instances through Systems Manager",
}

const ctl = "CTL.IAM.ESCALATE."
