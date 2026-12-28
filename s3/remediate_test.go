package s3

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/sufield/stave/pkg/stave"
	ts3 "github.com/sufield/transform/s3"
	_ "modernc.org/sqlite"
)

const (
	read = "CTL.S3.PUBLIC.001"
	list = "CTL.S3.PUBLIC.LIST.001"

	account = "111122223333"
	owner   = `{"Grantee":{"Type":"CanonicalUser","ID":"1f","URI":null},"Permission":"FULL_CONTROL"}`
	ownACL  = `{"Grants":[` + owner + `]}`
	openACL = `{"Grants":[` + owner + `,{"Grantee":{"Type":"Group","ID":null,"URI":"http://acs.amazonaws.com/groups/global/AllUsers"},"Permission":"READ"}]}`

	fixLine   = "aws s3api put-public-access-block --region us-east-1 --bucket web --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
	policyCmd = "aws s3api get-bucket-policy --region us-east-1 --bucket web --query Policy --output text"
)

// settings are the four, in the order of the CLI: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets.
type settings [4]bool

// bkt is one bucket; the zero value of each field but name is the usual one.
type bkt struct {
	name, partition, region, acl string
	statements                   []string // of its policy, each with %BUCKET% for its ARN; none is no policy
	set                          settings
}

func (b bkt) arn() string { return "arn:" + or(b.partition, "aws") + ":s3:::" + b.name }

func or(s, usual string) string {
	if s == "" {
		return usual
	}
	return s
}

const (
	readAll  = `{"Sid":"Files","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"%BUCKET%/*"}`
	listAll  = `{"Effect":"Allow","Principal":"*","Action":"s3:ListBucket","Resource":"%BUCKET%"}`
	oneOther = `{"Sid":"Partner","Effect":"Allow","Principal":{"AWS":"444455556666"},"Action":"s3:GetObject","Resource":"%BUCKET%/*"}`
)

func (b bkt) policy() any {
	if b.statements == nil {
		return nil
	}
	return strings.ReplaceAll(`{"Version":"2012-10-17","Statement":[`+strings.Join(b.statements, ",")+`]}`, "%BUCKET%", b.arn())
}

func fill(t *testing.T, db *sql.DB, buckets ...bkt) *sql.DB {
	t.Helper()
	do := func(q string, args ...any) {
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	do("CREATE TABLE s3_bucket (" + strings.Join(ts3.Tables["s3_bucket"], ", ") + ")")
	do("CREATE TABLE s3_account_settings (" + strings.Join(ts3.Tables["s3_account_settings"], ", ") + ")")
	do(ts3.MetaDDL("main"))
	do(`INSERT INTO _snapshot_meta (captured_at, account_id, plugin_version, schema_version) VALUES ('2026-12-26T00:00:00Z', ?, 'test', ?)`, account, ts3.SchemaVersion)
	do(`INSERT INTO s3_account_settings (account_id, block_public_acls, block_public_policy, ignore_public_acls, restrict_public_buckets) VALUES (?, 0, 0, 0, 0)`, account)
	for _, b := range buckets {
		do(`INSERT INTO s3_bucket (name, arn, account_id, region, block_public_acls, ignore_public_acls, block_public_policy, restrict_public_buckets, object_ownership_controls, acl, policy)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{"Rules":[{"ObjectOwnership":"BucketOwnerPreferred"}]}', ?, ?)`,
			b.name, b.arn(), account, or(b.region, "us-east-1"), bit(b.set[0]), bit(b.set[1]), bit(b.set[2]), bit(b.set[3]), or(b.acl, ownACL), b.policy())
	}
	return db
}

func bit(on bool) int {
	if on {
		return 1
	}
	return 0
}

func snapshot(t *testing.T, buckets ...bkt) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return fill(t, db, buckets...)
}

// args is what bash gives the aws program for a command line.
func args(t *testing.T, line string) []string {
	t.Helper()
	out, err := exec.Command("bash", "-c", `aws() { printf '%s\0' "$@"; }; `+line).Output()
	if err != nil {
		t.Fatalf("%s: %v", line, err)
	}
	return strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
}

// run changes the snapshot the way each command would change AWS: a setting
// that the command leaves out becomes false. Any other command fails.
func run(t *testing.T, db *sql.DB, commands []string) {
	t.Helper()
	names := []string{"BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"}
	for _, c := range commands {
		a := args(t, c)
		if len(a) != 8 || a[0] != "s3api" || a[1] != "put-public-access-block" || a[2] != "--region" || a[4] != "--bucket" || a[6] != "--public-access-block-configuration" {
			t.Fatalf("unexpected command %q", a)
		}
		var set settings
		for pair := range strings.SplitSeq(a[7], ",") {
			name, value, _ := strings.Cut(pair, "=")
			i := slices.Index(names, name)
			on, err := strconv.ParseBool(value)
			if i < 0 || err != nil {
				t.Fatalf("unexpected setting %q", pair)
			}
			set[i] = on
		}
		r, err := db.Exec(`UPDATE s3_bucket SET block_public_acls = ?, ignore_public_acls = ?, block_public_policy = ?, restrict_public_buckets = ? WHERE region = ? AND name = ?`,
			bit(set[0]), bit(set[1]), bit(set[2]), bit(set[3]), a[3], a[5])
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := r.RowsAffected(); n != 1 {
			t.Fatalf("%s changed %d buckets, want 1", c, n)
		}
	}
}

// result is what transform and Stave conclude about one bucket.
type result struct {
	findings  []stave.Finding
	controls  []string // of findings, sorted; chains included
	undecided []string // which of read and list Stave could not decide
	read      string   // public_read: true, false or missing
}

// conclude returns the result of every bucket, by ARN.
func conclude(t *testing.T, db *sql.DB) map[string]result {
	t.Helper()
	snap, err := ts3.Transform(t.Context(), db, ts3.Options{CollectedBy: "arn:aws:iam::" + account + ":user/reader"})
	if err != nil {
		t.Fatal(err)
	}
	r, err := snap.Reader()
	if err != nil {
		t.Fatal(err)
	}
	observation, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	a, err := stave.Apply(t.Context(), stave.Config{Snapshot: bytes.NewReader(observation), EvalTime: time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Assets []struct {
			ID         string
			Properties struct {
				Storage struct {
					Access struct {
						Read *bool `json:"public_read"`
					}
				}
			}
		}
	}
	if err := json.Unmarshal(observation, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]result{}
	for _, asset := range doc.Assets {
		one := result{read: "missing"}
		if v := asset.Properties.Storage.Access.Read; v != nil {
			one.read = strconv.FormatBool(*v)
		}
		for _, f := range a.Findings {
			if string(f.AssetID) == asset.ID {
				one.findings = append(one.findings, f)
				one.controls = append(one.controls, string(f.ControlID))
			}
		}
		for _, f := range a.ChainFindings {
			if string(f.AssetID) == asset.ID {
				one.controls = append(one.controls, string(f.ChainID))
			}
		}
		for _, f := range a.Indeterminate { // others need data that the snapshot never has
			if string(f.AssetID) == asset.ID && (f.ControlID == read || f.ControlID == list) {
				one.undecided = append(one.undecided, string(f.ControlID))
			}
		}
		slices.Sort(one.controls)
		slices.Sort(one.undecided)
		out[asset.ID] = one
	}
	return out
}

func captured(t *testing.T, db *sql.DB) string {
	t.Helper()
	b, err := ts3.Captured(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// short checks one short field: not empty, within its limit (0 for none), no ARN or control ID.
func short(t *testing.T, field, text string, limit int) {
	t.Helper()
	if n := utf8.RuneCountInString(text); n == 0 || limit > 0 && n > limit {
		t.Errorf("%s has %d characters, want 1 to %d: %q", field, n, limit, text)
	}
	if strings.Contains(text, "arn:") || strings.Contains(text, "CTL.") {
		t.Errorf("%s has an ARN or a control ID: %q", field, text)
	}
}

func checkWording(t *testing.T, fix Fix) {
	t.Helper()
	short(t, "Problem", fix.Problem, 60)
	short(t, "Why", fix.Why, 120)
	for _, s := range fix.Before {
		short(t, "Before", s.Text, 0)
		if !strings.Contains(s.Text, "Go if") {
			t.Errorf("Before doesn't say what means go: %q", s.Text)
		}
	}
	for _, n := range fix.Notes {
		limit := 80
		if strings.Contains(n, "aws ") {
			limit = 0
		}
		short(t, "Notes", n, limit)
	}
	if text := show(fix); strings.Contains(text, "%s") || strings.Contains(text, "%!") {
		t.Errorf("a template isn't filled in: %s", text)
	}
}

func show(f Fix) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	e.Encode(f)
	return b.String()
}

func remediate(t *testing.T, db *sql.DB, findings ...stave.Finding) []Fix {
	t.Helper()
	fixes, err := Remediate(t.Context(), db, findings)
	if err != nil || len(fixes) != len(findings) {
		t.Fatalf("got %d fixes for %d findings, %v", len(fixes), len(findings), err)
	}
	return fixes
}

func finding(bucket, control string) stave.Finding {
	return stave.Finding{AssetID: stave.AssetID(bucket), ControlID: stave.ControlID(control)}
}

// Each fix on data, in all three partitions: before, after the fix, after Undo.
// All buckets are in one snapshot, because Stave takes seconds for each run.
func TestFix(t *testing.T) {
	const policy, acl, both = "through its bucket policy.", "through its ACL.", "through its bucket policy and its ACL."
	open := []string{readAll, listAll}
	type row struct {
		name       string
		bucket     bkt
		controls   []string          // Stave's findings before
		readBefore string            // public_read before
		through    map[string]string // control to what its Why names
		undo       string
	}
	rows := []row{
		{"policy only", bkt{statements: open}, []string{read, list}, "true", map[string]string{read: policy, list: policy},
			"BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false"},
		{"policy, files only", bkt{statements: []string{oneOther, readAll}}, []string{read}, "true", map[string]string{read: policy},
			"BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false"},
		{"ACL only", bkt{acl: openACL}, []string{list}, "missing", map[string]string{list: acl},
			"BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false"},
		{"policy and ACL", bkt{statements: open, acl: openACL}, []string{read, list}, "true", map[string]string{read: policy, list: both},
			"BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false"},
		{"files by policy, list by ACL", bkt{statements: []string{readAll}, acl: openACL}, []string{read, list}, "true", map[string]string{read: policy, list: acl},
			"BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false"},
		{"partly on: the two Block settings", bkt{statements: open, acl: openACL, set: settings{true, false, true, false}}, []string{read, list}, "true", map[string]string{read: policy, list: both},
			"BlockPublicAcls=true,IgnorePublicAcls=false,BlockPublicPolicy=true,RestrictPublicBuckets=false"},
		{"partly on: the ACL settings", bkt{statements: open, acl: openACL, set: settings{true, true, false, false}}, []string{read, list}, "true", map[string]string{read: policy, list: policy},
			"BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=false,RestrictPublicBuckets=false"},
		{"partly on: the policy settings", bkt{statements: open, acl: openACL, set: settings{false, false, true, true}}, []string{list}, "missing", map[string]string{list: acl},
			"BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=true,RestrictPublicBuckets=true"},
	}
	type check struct {
		row
		b bkt
	}
	var checks []check
	var buckets, others []bkt
	for _, p := range []struct{ partition, region string }{{"aws", "eu-west-1"}, {"aws-us-gov", "us-gov-west-1"}, {"aws-cn", "cn-north-1"}} {
		for i, c := range rows {
			b := c.bucket
			b.name, b.partition, b.region = "web"+strconv.Itoa(i), p.partition, p.region
			checks, buckets = append(checks, check{c, b}), append(buckets, b)
		}
		others = append(others, bkt{name: "other", partition: p.partition, region: p.region, statements: open, acl: openACL}) // never fixed
	}
	db := snapshot(t, append(buckets, others...)...)
	start := captured(t, db)
	before := conclude(t, db)
	fixes := map[string][]Fix{}
	for _, c := range checks {
		fixes[c.b.arn()] = remediate(t, db, before[c.b.arn()].findings...)
	}
	if captured(t, db) != start {
		t.Fatal("Remediate changed the snapshot")
	}
	for _, c := range checks {
		if len(fixes[c.b.arn()]) == 0 {
			t.Fatalf("%s, %s: no finding before", c.name, c.b.arn())
		}
		run(t, db, fixes[c.b.arn()][0].Commands)
	}
	after := conclude(t, db)
	for _, c := range checks {
		run(t, db, fixes[c.b.arn()][0].Undo)
	}
	undone := conclude(t, db)
	if captured(t, db) != start {
		t.Error("Undo didn't restore the snapshot exactly")
	}
	for _, o := range others {
		if was := before[o.arn()]; len(was.controls) != 2 || !reflect.DeepEqual(after[o.arn()].controls, was.controls) {
			t.Errorf("%s changed: %v, was %v", o.arn(), after[o.arn()].controls, was.controls)
		}
	}

	for _, c := range checks {
		t.Run(c.name+", "+c.b.partition, func(t *testing.T) {
			b, before, after, undone := c.b, before[c.b.arn()], after[c.b.arn()], undone[c.b.arn()]
			for _, r := range []struct {
				when string
				result
			}{{"before", before}, {"after the fix", after}, {"after Undo", undone}} {
				t.Logf("%s: findings %v, undecided %v, public_read %s", r.when, r.controls, r.undecided, r.read)
			}
			if !slices.Equal(before.controls, c.controls) || before.read != c.readBefore {
				t.Errorf("before: %v, public_read %s, want %v, %s", before.controls, before.read, c.controls, c.readBefore)
			}
			if len(after.controls) != 0 || len(after.undecided) != 0 || after.read != "false" {
				t.Error("after the fix: want no finding, nothing undecided and public_read false")
			}
			if !slices.Equal(undone.controls, before.controls) || !slices.Equal(undone.undecided, before.undecided) || undone.read != before.read {
				t.Error("after Undo: want the same as before")
			}
			fixes := fixes[b.arn()]
			for i, fix := range fixes {
				control := string(before.findings[i].ControlID)
				if fix.Bucket != b.arn() || fix.Control != control || fix.NoFix != "" || len(fix.Affects) != 0 {
					t.Fatalf("got %+v", fix)
				}
				checkWording(t, fix)
				if !slices.Equal(fix.Closes, c.controls) {
					t.Errorf("Closes is %v, want %v", fix.Closes, c.controls)
				}
				if !slices.Equal(fix.Commands, fixes[0].Commands) || !slices.Equal(fix.Undo, fixes[0].Undo) {
					t.Errorf("two findings, two commands: %q and %q", fix.Commands, fixes[0].Commands)
				}
				words := []string{"s3api", "put-public-access-block", "--region", b.region, "--bucket", b.name, "--public-access-block-configuration"}
				if len(fix.Undo) != 1 || !slices.Equal(args(t, fix.Undo[0]), append(words, c.undo)) {
					t.Errorf("Undo is %q, want %s", fix.Undo, c.undo)
				}
				if !strings.Contains(fix.Why, c.through[control]) {
					t.Errorf("%s: Why is %q, want %q", control, fix.Why, c.through[control])
				}
				if (control == list) != strings.Contains(fix.Why, "names of the files, not their content") {
					t.Errorf("%s: Why is %q", control, fix.Why)
				}
				if alsoNote := slices.ContainsFunc(fix.Notes, func(n string) bool { return strings.HasPrefix(n, "The same command also") }); alsoNote != (len(c.controls) == 2) {
					t.Errorf("Closes %v, Notes %q", fix.Closes, fix.Notes)
				}
				if uploads := slices.Contains(fix.Notes, "After the fix, an upload that asks for a public ACL is refused."); uploads == b.set[0] {
					t.Errorf("BlockPublicAcls %v, Notes %q", b.set[0], fix.Notes)
				}
				fromPolicy := strings.Contains(c.through[read]+c.through[list], "its bucket policy")
				if saves := strings.Contains(fix.Details, "S3 refuses to save a public bucket policy"); saves != (fromPolicy && !b.set[2]) {
					t.Errorf("%s: BlockPublicPolicy %v, open through the policy %v, Details %s", control, b.set[2], fromPolicy, fix.Details)
				}
				if !slices.Contains(fix.Notes, "Undo makes this bucket public again.") {
					t.Errorf("no note on Undo: %q", fix.Notes)
				}
				if len(fix.Before) != 2 || !strings.Contains(fix.Before[0].Text, "public website or download page") || !strings.Contains(fix.Before[1].Text, "another AWS account") {
					t.Fatalf("Before is %+v", fix.Before)
				}
				if got, want := args(t, fix.Before[1].Command), []string{"s3api", "get-bucket-policy", "--region", b.region, "--bucket", b.name, "--query", "Policy", "--output", "text"}; !slices.Equal(got, want) {
					t.Errorf("policy command\n got %q\nwant %q", got, want)
				}
			}

		})
	}
}

// One fix, whole.
func TestText(t *testing.T) {
	b := bkt{name: "web", statements: []string{readAll, listAll}, acl: openACL}
	db := snapshot(t, b)
	fixes := remediate(t, db, finding(b.arn(), read), finding(b.arn(), list))
	t.Logf("%s", show(fixes[1]))
	undo := strings.ReplaceAll(fixLine, "true", "false")
	want := Fix{
		Bucket: b.arn(), Control: list,
		Problem: "Anyone on the internet can list the files in this bucket",
		Why:     "They get the list through its bucket policy and its ACL. It shows the names of the files, not their content.",
		Closes:  []string{read, list},
		Before: []Step{
			{"Check whether this bucket is a public website or download page. Go if it isn't. If it is, stop: this fix takes it offline.", ""},
			{"Check whether another AWS account uses this bucket through its policy. Go if none does. If one does, don't run this fix yet: it cuts that account off too, even if the policy names it.", policyCmd},
		},
		Commands: []string{fixLine},
		Undo:     []string{undo},
		Notes: []string{
			"The same command also stops anyone from reading its files.",
			"After the fix, an upload that asks for a public ACL is refused.",
			"Undo makes this bucket public again.",
			"Made from a snapshot taken at 2026-12-26T00:00:00Z.",
			"Take a new one if this bucket has changed since.",
		},
		Details: fixes[1].Details,
	}
	if !reflect.DeepEqual(fixes[1], want) {
		t.Errorf("got\n%s\nwant\n%s", show(fixes[1]), show(want))
	}
	if got := "They need no AWS login. They get the files through its bucket policy."; fixes[0].Why != got || fixes[0].Problem != "Anyone on the internet can read files in this bucket" {
		t.Errorf("got %q, %q", fixes[0].Problem, fixes[0].Why)
	}
	for _, w := range []string{"see the names of the files in bucket web in us-east-1", "its bucket policy (statement #1, counted from 0) and its ACL.",
		"`" + policyCmd + "`", "`aws s3api get-public-access-block --region us-east-1 --bucket web`", "running the command once closes both"} {
		if !strings.Contains(fixes[1].Details, w) {
			t.Errorf("no %q in Details: %s", w, fixes[1].Details)
		}
	}
	if !strings.Contains(fixes[0].Details, "its bucket policy (statement Files).") {
		t.Errorf("Details doesn't name the statement: %s", fixes[0].Details)
	}
}

// If the ACL is the only way in, the fix may not touch what the policy allows.
func TestACLOnlyCheck(t *testing.T) {
	b := bkt{name: "web", acl: openACL, statements: []string{oneOther}}
	fix := remediate(t, snapshot(t, b), finding(b.arn(), list))[0]
	if s := fix.Before[1]; !strings.Contains(s.Text, "it can cut that account off too") || !strings.Contains(s.Text, "NoSuchBucketPolicy") || s.Command != policyCmd {
		t.Errorf("got %+v", s)
	}
}

// Without the account's row the fix says so and how to look; with it, it doesn't.
func TestAccountSettings(t *testing.T) {
	b := bkt{name: "web", partition: "aws-us-gov", region: "us-gov-west-1", acl: openACL}
	db := snapshot(t, b)
	const command = "aws s3control get-public-access-block --region us-gov-west-1 --account-id " + account
	if fix := remediate(t, db, finding(b.arn(), list))[0]; strings.Contains(show(fix), "account-wide") || strings.Contains(show(fix), "s3control") {
		t.Errorf("the setting was read: %s", show(fix))
	}
	if _, err := db.Exec(`DELETE FROM s3_account_settings`); err != nil {
		t.Fatal(err)
	}
	fix := remediate(t, db, finding(b.arn(), list))[0]
	checkWording(t, fix)
	want := []string{"The account-wide setting wasn't read. It may already block this bucket.", "To see it: " + command}
	if len(fix.Notes) < 2 || !slices.Equal(fix.Notes[:2], want) || !strings.Contains(fix.Details, "`"+command+"`") {
		t.Errorf("Notes\n got %q\nwant %q first\nDetails %s", fix.Notes, want, fix.Details)
	}
}

func TestNoFix(t *testing.T) {
	open := bkt{name: "web", statements: []string{readAll}}
	const mismatch = "Take a new snapshot: this one doesn't show this problem"
	for _, c := range []struct {
		name, control string
		bucket        bkt
		text          string
		details       []string
	}{
		{"only the other problem is open", list, open, mismatch, []string{open.arn(), "see the names of the files in", "not made from this snapshot"}},
		{"nothing is open", read, bkt{name: "shut"}, mismatch, []string{"arn:aws:s3:::shut", "read files in", "not made from this snapshot"}},
		{"all four are on", read, bkt{name: "shut", statements: []string{readAll}, set: settings{true, true, true, true}}, mismatch, nil},
		{"not in the snapshot", read, bkt{name: "gone"}, "Take a new snapshot: this bucket is not in this one", []string{"arn:aws:s3:::gone", "not in the snapshot"}},
		{"unknown control", "CTL.S3.NOPE.001", open, "Fix this one by hand: there is no ready fix for it", []string{"CTL.S3.NOPE.001"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			rows := []bkt{{name: "fine"}}
			if c.bucket.name != "gone" {
				rows = append(rows, c.bucket)
			}
			fix := remediate(t, snapshot(t, rows...), finding(c.bucket.arn(), c.control))[0]
			if want := (Fix{Bucket: c.bucket.arn(), Control: c.control, NoFix: c.text, Details: fix.Details}); !reflect.DeepEqual(fix, want) {
				t.Fatalf("got %+v\nwant %+v", fix, want)
			}
			t.Logf("%s\n%s", fix.NoFix, fix.Details)
			short(t, "NoFix", fix.NoFix, 60)
			for _, w := range c.details {
				if !strings.Contains(fix.Details, w) {
					t.Errorf("no %q in: %s", w, fix.Details)
				}
			}
		})
	}
}

// A value transform can't read is its error, not a guess and not a NoFix.
func TestUnreadable(t *testing.T) {
	b := bkt{name: "web", acl: `{"Grants":"all"}`}
	if _, err := Remediate(t.Context(), snapshot(t, b), []stave.Finding{finding(b.arn(), list)}); err == nil || !strings.Contains(err.Error(), "E_ACL_UNKNOWN") {
		t.Errorf("got %v", err)
	}
}

// One call, on a read-only snapshot: each fix in its finding's place, and what
// the finding gets when asked alone. No byte changes and no TEMP object stays.
func TestRemediate(t *testing.T) {
	file := filepath.Join(t.TempDir(), "snapshot.db")
	db, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	a, b := bkt{name: "web", statements: []string{readAll, listAll}}, bkt{name: `it's $(false) *`, acl: openACL}
	fill(t, db, a, b)
	db.Close()
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if db, err = sql.Open("sqlite", "file:"+file+"?mode=ro"); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1) // so the count below looks at the connection Remediate used
	findings := []stave.Finding{finding(a.arn(), list), finding(b.arn(), read), finding(b.arn(), list), finding("gone", read), finding(a.arn(), "CTL.X"), finding(a.arn(), read)}
	hasFix := []bool{true, false, true, false, false, true}
	fixes := remediate(t, db, findings...)
	for i, f := range findings {
		fix := fixes[i]
		if fix.Bucket != string(f.AssetID) || fix.Control != string(f.ControlID) || fix.Details == "" || (fix.NoFix == "") != hasFix[i] || (len(fix.Commands) == 1) != hasFix[i] {
			t.Errorf("%d: got %+v", i, fix)
		}
		if alone := remediate(t, db, f)[0]; !reflect.DeepEqual(alone, fix) {
			t.Errorf("%d: asked alone\n got %+v\nwant %+v", i, alone, fix)
		}
	}
	for _, line := range append(slices.Clone(fixes[2].Commands), fixes[2].Undo[0], fixes[2].Before[1].Command) {
		if got := args(t, line)[5]; got != b.name {
			t.Errorf("the shell gives bucket %q, want %q", got, b.name)
		}
	}
	if fixes, err := Remediate(t.Context(), db, nil); err != nil || len(fixes) != 0 {
		t.Errorf("no findings: got %+v, %v", fixes, err)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM temp.sqlite_schema`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d TEMP objects left, %v", n, err)
	}
	if after, err := os.ReadFile(file); err != nil || !bytes.Equal(before, after) {
		t.Errorf("the snapshot's bytes changed, %v", err)
	}
}
