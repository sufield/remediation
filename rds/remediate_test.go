package rds

import (
	"bytes"
	"database/sql"
	"encoding/json"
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
	trds "github.com/sufield/transform/rds"
	_ "modernc.org/sqlite"
)

const (
	public     = "CTL.RDS.PUBLIC.001"
	encrypt    = "CTL.RDS.ENCRYPT.001"
	incomplete = "CTL.RDS.INCOMPLETE.001"
	chain      = "eol_database_phi_exposure" // comes with public and encrypt together, and goes with public

	account = "111122223333"

	anyone     = string(trds.Anyone)
	somePublic = string(trds.SomePublic)
	notCertain = string(trds.NotCertain)
	noPublic   = string(trds.NoPublic)
)

// whys is the whole Why for each Inbound.
var whys = map[string]string{
	anyone:     "Its security group lets anyone on the internet try to connect.",
	somePublic: "Its security group lets in some public addresses.",
	notCertain: "The snapshot can't tell whether its security group lets the internet in.",
	noPublic:   "Its security group keeps the internet out now, but one new rule could let it in.",
}

// database is one database instance, not encrypted unless it says so. rules is
// the ip_permissions of each of its security groups, by ID; "" is a group that
// isn't in the snapshot.
type database struct {
	name, partition, region string
	engine, cluster         string
	private, encrypted      bool
	noPort                  bool // as on the local emulator, which shows a port of its own
	rules                   map[string]string
}

func (d database) arn() string {
	return "arn:" + or(d.partition, "aws") + ":rds:" + or(d.region, "us-east-1") + ":" + account + ":db:" + d.name
}

func or(s, usual string) string {
	if s == "" {
		return usual
	}
	return s
}

// tcp is one entry of ip_permissions: a peer that gets in on these ports.
func tcp(from, to int, peer string) string {
	list := `"IpRanges":[{"CidrIp":"` + peer + `"}]`
	switch {
	case strings.HasPrefix(peer, "pl-"):
		list = `"PrefixListIds":[{"PrefixListId":"` + peer + `"}]`
	case strings.HasPrefix(peer, "sg-"):
		list = `"UserIdGroupPairs":[{"GroupId":"` + peer + `"}]`
	}
	return `{"IpProtocol":"tcp","FromPort":` + strconv.Itoa(from) + `,"ToPort":` + strconv.Itoa(to) + `,` + list + `}`
}

func fill(t *testing.T, db *sql.DB, databases ...database) *sql.DB {
	t.Helper()
	do := func(q string, args ...any) {
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	do("CREATE TABLE rds_db_instance (" + strings.Join(trds.Tables["rds_db_instance"], ", ") + ")")
	do("CREATE TABLE vpc_security_group (" + strings.Join(trds.Tables["vpc_security_group"], ", ") + ")")
	do(trds.MetaDDL("main"))
	do(`INSERT INTO _snapshot_meta (captured_at, account_id, plugin_version, schema_version) VALUES ('2026-12-28T00:00:00Z', ?, 'test', ?)`, account, trds.SchemaVersion)
	known := map[string]bool{}
	for _, d := range databases {
		type attached struct{ VpcSecurityGroupId, Status string }
		groups := []attached{}
		for id, rules := range d.rules {
			groups = append(groups, attached{id, "active"})
			if rules != "" && !known[id] {
				known[id] = true
				do(`INSERT INTO vpc_security_group (group_id, ip_permissions) VALUES (?, ?)`, id, "["+strings.TrimSpace(rules)+"]")
			}
		}
		slices.SortFunc(groups, func(a, b attached) int { return strings.Compare(a.VpcSecurityGroupId, b.VpcSecurityGroupId) })
		list, err := json.Marshal(groups)
		if err != nil {
			t.Fatal(err)
		}
		address, port := "x.abc.rds.amazonaws.com", 3306
		if d.noPort {
			address, port = "127.0.0.1", 36817
		}
		var cluster any
		if d.cluster != "" {
			cluster = d.cluster
		}
		do(`INSERT INTO rds_db_instance (db_instance_identifier, arn, account_id, region, engine, db_cluster_identifier, endpoint_address, endpoint_port, publicly_accessible, storage_encrypted, vpc_security_groups)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			d.name, d.arn(), account, or(d.region, "us-east-1"), or(d.engine, "mysql"), cluster, address, port, !d.private, d.encrypted, string(list))
	}
	return db
}

func snapshot(t *testing.T, databases ...database) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return fill(t, db, databases...)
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

// words is what a command on one database must give the aws program.
func words(d database, command string, rest ...string) []string {
	return append([]string{"rds", command, "--region", or(d.region, "us-east-1"), "--db-instance-identifier", d.name}, rest...)
}

// run changes the snapshot the way each command would change AWS: only
// PubliclyAccessible of one database that exists. Any other command fails.
func run(t *testing.T, db *sql.DB, commands []string) {
	t.Helper()
	for _, c := range commands {
		a := args(t, c)
		if len(a) != 7 || a[0] != "rds" || a[1] != "modify-db-instance" || a[2] != "--region" || a[4] != "--db-instance-identifier" ||
			a[6] != "--publicly-accessible" && a[6] != "--no-publicly-accessible" {
			t.Fatalf("unexpected command %q", a)
		}
		r, err := db.Exec(`UPDATE rds_db_instance SET publicly_accessible = ? WHERE region = ? AND db_instance_identifier = ?`, a[6] == "--publicly-accessible", a[3], a[5])
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := r.RowsAffected(); n != 1 {
			t.Fatalf("%s changed %d databases, want 1", c, n)
		}
	}
}

// conclude returns the control or chain of every finding that Stave has on each
// database, by ARN, sorted.
func conclude(t *testing.T, db *sql.DB) map[string][]string {
	t.Helper()
	snap, err := trds.Transform(t.Context(), db, trds.Options{CollectedBy: "arn:aws:iam::" + account + ":user/reader"})
	if err != nil {
		t.Fatal(err)
	}
	r, err := snap.Reader()
	if err != nil {
		t.Fatal(err)
	}
	a, err := stave.Apply(t.Context(), stave.Config{Snapshot: r, EvalTime: time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, f := range a.Findings {
		out[string(f.AssetID)] = append(out[string(f.AssetID)], string(f.ControlID))
	}
	for _, f := range a.ChainFindings {
		out[string(f.AssetID)] = append(out[string(f.AssetID)], string(f.ChainID))
	}
	for _, controls := range out {
		slices.Sort(controls)
	}
	return out
}

func captured(t *testing.T, db *sql.DB) string {
	t.Helper()
	b, err := trds.Captured(t.Context(), db)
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
	text := show(fix)
	if strings.Contains(text, "%s") || strings.Contains(text, "%!") {
		t.Errorf("a template isn't filled in: %s", text)
	}
	for _, never := range []string{"--apply-immediately", "can be reached", "is reachable", "can connect"} { // route tables were not read
		if strings.Contains(text, never) {
			t.Errorf("says %q: %s", never, text)
		}
	}
	if fix.NoFix != "" {
		short(t, "NoFix", fix.NoFix, 60)
		return
	}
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

func finding(database, control string) stave.Finding {
	return stave.Finding{AssetID: stave.AssetID(database), ControlID: stave.ControlID(control)}
}

// Each fix on data, in all three partitions: before, after the fix, after Undo.
// All databases are in one snapshot, because Stave takes seconds for each run.
func TestFix(t *testing.T) {
	both := []string{encrypt, public, chain}
	rows := []struct {
		name    string
		d       database
		inbound string
		before  []string // the findings; the fix takes away public and its chain, and nothing else
		details []string // what Details says of the groups and rules
		groups  []string // the groups that a note shows
	}{
		{"anyone", database{rules: map[string]string{"sg-any": tcp(3306, 3306, "0.0.0.0/0")}}, anyone, both,
			[]string{"Security group sg-any lets in 0.0.0.0/0 on TCP port 3306."}, []string{"sg-any"}},
		{"some public, on a range of ports", database{rules: map[string]string{"sg-some": tcp(3000, 4000, "203.0.113.0/24")}}, somePublic, both,
			[]string{"Security group sg-some lets in 203.0.113.0/24 on TCP ports 3000 to 4000."}, []string{"sg-some"}},
		{"not certain, a prefix list", database{rules: map[string]string{"sg-list": tcp(3306, 3306, "pl-1")}}, notCertain, both,
			[]string{"Security group sg-list lets in prefix list pl-1 on TCP port 3306.", "The snapshot doesn't have the ranges of a prefix list."}, []string{"sg-list"}},
		{"not certain, a group that isn't there", database{rules: map[string]string{"sg-gone": ""}}, notCertain, both,
			[]string{"Security group sg-gone isn't in the snapshot."}, []string{"sg-gone"}},
		{"not certain, no port", database{noPort: true, rules: map[string]string{"sg-any": tcp(3306, 3306, "0.0.0.0/0")}}, notCertain, both,
			[]string{"Security group sg-any lets in 0.0.0.0/0 on TCP port 3306.", "The snapshot doesn't have the port of the database"}, []string{"sg-any"}},
		{"no public", database{rules: map[string]string{"sg-vpc": tcp(3306, 3306, "172.16.0.0/16")}}, noPublic, both,
			[]string{"Security group sg-vpc lets in 172.16.0.0/16 on TCP port 3306."}, nil},
		{"no public, no rule", database{rules: map[string]string{"sg-none": " "}}, noPublic, both,
			[]string{"None of its rules is for the port of the database."}, nil},
		{"three groups", database{rules: map[string]string{"sg-vpc": tcp(3306, 3306, "172.16.0.0/16"), "sg-all": `{"IpProtocol":"-1","IpRanges":[{"CidrIp":"0.0.0.0/0"}]}`,
			"sg-some": tcp(3000, 4000, "203.0.113.0/24")}}, anyone, both,
			[]string{"Security group sg-all lets in 0.0.0.0/0 on every port. Security group sg-some lets in 203.0.113.0/24"}, []string{"sg-all", "sg-some"}},
		{"encrypted", database{encrypted: true, rules: map[string]string{"sg-vpc": tcp(3306, 3306, "172.16.0.0/16")}}, noPublic, []string{public}, nil, nil},
		{"Aurora", database{engine: "aurora-mysql", cluster: "c", rules: map[string]string{"sg-vpc": tcp(3306, 3306, "172.16.0.0/16")}}, noPublic,
			[]string{incomplete, public}, nil, nil},
	}
	type check struct {
		row int
		d   database
	}
	var checks []check
	var databases, others []database
	for _, p := range []struct{ partition, region string }{{"aws", "eu-west-1"}, {"aws-us-gov", "us-gov-west-1"}, {"aws-cn", "cn-north-1"}} {
		for i, c := range rows {
			d := c.d
			d.name, d.partition, d.region = "db"+strconv.Itoa(i), p.partition, p.region
			checks, databases = append(checks, check{i, d}), append(databases, d)
		}
		others = append(others, database{name: "other", partition: p.partition, region: p.region, rules: map[string]string{"sg-any": tcp(3306, 3306, "0.0.0.0/0")}}) // never fixed
	}
	db := snapshot(t, append(slices.Clone(databases), others...)...)
	start := captured(t, db)
	before := conclude(t, db)
	fixes := map[string]map[string]Fix{}
	for _, c := range checks {
		fixes[c.d.arn()] = map[string]Fix{}
		for _, control := range before[c.d.arn()] {
			fixes[c.d.arn()][control] = remediate(t, db, finding(c.d.arn(), control))[0]
		}
	}
	if captured(t, db) != start {
		t.Fatal("Remediate changed the snapshot")
	}
	for _, c := range checks {
		run(t, db, fixes[c.d.arn()][public].Commands)
	}
	after, fixed := conclude(t, db), captured(t, db)
	for i := range databases {
		databases[i].private = true
	}
	if fixed != captured(t, snapshot(t, append(databases, others...)...)) {
		t.Error("the fixes changed more or less than PubliclyAccessible of the databases they are for")
	}
	for _, c := range checks {
		run(t, db, fixes[c.d.arn()][public].Undo)
	}
	undone := conclude(t, db)
	if captured(t, db) != start {
		t.Error("Undo didn't restore the snapshot exactly")
	}
	for _, o := range others {
		if !slices.Equal(before[o.arn()], both) || !slices.Equal(after[o.arn()], both) {
			t.Errorf("%s: %v, then %v, want %v", o.arn(), before[o.arn()], after[o.arn()], both)
		}
	}

	snap, err := trds.Transform(t.Context(), db, trds.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range checks {
		row := rows[c.row]
		t.Run(row.name+", "+c.d.partition, func(t *testing.T) {
			d := c.d
			rest := slices.DeleteFunc(slices.Clone(row.before), func(s string) bool { return s == public || s == chain })
			for _, r := range []struct {
				when      string
				got, want []string
			}{{"before", before[d.arn()], row.before}, {"after the fix", after[d.arn()], rest}, {"after Undo", undone[d.arn()], row.before}} {
				t.Logf("%s: findings %v, want %v", r.when, r.got, r.want)
				if !slices.Equal(r.got, r.want) {
					t.Errorf("%s: findings %v, want %v", r.when, r.got, r.want)
				}
			}
			if got := string(snap.Database(d.arn()).Inbound); got != row.inbound { // the row says what it means to test
				t.Errorf("transform says %q, want %q", got, row.inbound)
			}
			for control, fix := range fixes[d.arn()] {
				checkWording(t, fix)
				if fix.Database != d.arn() || fix.Control != control || (fix.NoFix == "") != (control == public) || len(fix.Affects) != 0 {
					t.Errorf("got %+v", fix)
				}
			}
			fix := fixes[d.arn()][public]
			if fix.Problem != "This database has a public address" || fix.Why != whys[row.inbound] {
				t.Errorf("got %q, %q, want %q", fix.Problem, fix.Why, whys[row.inbound])
			}
			if len(fix.Commands) != 1 || len(fix.Undo) != 1 {
				t.Fatalf("Commands %q, Undo %q, want one each", fix.Commands, fix.Undo)
			}
			for _, l := range []struct {
				line string
				want []string
			}{{fix.Commands[0], words(d, "modify-db-instance", "--no-publicly-accessible")}, {fix.Undo[0], words(d, "modify-db-instance", "--publicly-accessible")}} {
				if got := args(t, l.line); !slices.Equal(got, l.want) {
					t.Errorf("\n got %q\nwant %q", got, l.want)
				}
			}
			for _, w := range append(row.details, whys[row.inbound]) {
				if !strings.Contains(fix.Details, w) {
					t.Errorf("no %q in Details: %s", w, fix.Details)
				}
			}
			var groups []string
			for _, n := range fix.Notes {
				if _, command, ok := strings.Cut(n, ": aws "); ok {
					a := args(t, "aws "+command)
					if want := []string{"ec2", "describe-security-groups", "--region", d.region, "--group-ids"}; len(a) != 6 || !slices.Equal(a[:5], want) {
						t.Fatalf("got %q, want %q and a group", a, want)
					}
					groups = append(groups, a[5])
				}
			}
			if !slices.Equal(groups, row.groups) {
				t.Errorf("the notes show %q, want %q", groups, row.groups)
			}
			if !slices.Contains(fix.Notes, "After Undo, the public address can be a different one.") {
				t.Errorf("Notes %q", fix.Notes)
			}
			if len(fix.Before) != 1 || !strings.Contains(fix.Before[0].Text, "an office, a laptop or another provider") || !strings.Contains(fix.Before[0].Text, "stop") {
				t.Errorf("Before is %+v", fix.Before)
			}
		})
	}
}

// lab is TerraGoat's database as Steampipe returned it on the emulator.
var lab = database{name: "rds-000000000000-acme-dev", region: "us-west-2", noPort: true,
	rules: map[string]string{"sg-0000000000000016f": tcp(3306, 3306, "172.16.0.0/16")}}

// Both answers for the lab, whole.
func TestText(t *testing.T) {
	fixes := remediate(t, snapshot(t, lab), finding(lab.arn(), public), finding(lab.arn(), encrypt))
	for _, fix := range fixes {
		t.Logf("%s", show(fix))
		checkWording(t, fix)
	}
	want := []Fix{{
		Database: lab.arn(), Control: public,
		Problem: "This database has a public address",
		Why:     "Its security group keeps the internet out now, but one new rule could let it in.",
		Before: []Step{{"Check whether something outside the VPC connects to this database, such as an office, a laptop or another provider. " +
			"Go if nothing does. If something does, stop: it will lose the connection.", ""}},
		Commands: []string{"aws rds modify-db-instance --region us-west-2 --db-instance-identifier rds-000000000000-acme-dev --no-publicly-accessible"},
		Undo:     []string{"aws rds modify-db-instance --region us-west-2 --db-instance-identifier rds-000000000000-acme-dev --publicly-accessible"},
		Notes: []string{
			"The fix doesn't change the security group.",
			"After Undo, the public address can be a different one.",
			"Made from a snapshot taken at 2026-12-28T00:00:00Z.",
			"Take a new one if this database has changed since.",
		},
		Details: fixes[0].Details,
	}, {
		Database: lab.arn(), Control: encrypt,
		NoFix:   "Make a new, encrypted database: this one can't be changed",
		Details: fixes[1].Details,
	}}
	if !reflect.DeepEqual(fixes, want) {
		t.Errorf("got\n%s%s\nwant\n%s%s", show(fixes[0]), show(fixes[1]), show(want[0]), show(want[1]))
	}
	for i, all := range [][]string{
		{"Security group sg-0000000000000016f lets in 172.16.0.0/16 on TCP port 3306.", "no route tables", "`aws rds describe-db-instances --region us-west-2 --db-instance-identifier rds-000000000000-acme-dev`"},
		{"can't be encrypted in place", "blue/green deployment", "the least downtime", "read replica in the same region", "promote it", "Restore a snapshot", "with a KMS key", "the switchover does that"},
	} {
		for _, w := range all {
			if !strings.Contains(fixes[i].Details, w) {
				t.Errorf("no %q in Details: %s", w, fixes[i].Details)
			}
		}
	}
}

func TestNoFix(t *testing.T) {
	const mismatch = "Take a new snapshot: this one doesn't show this problem"
	rules := map[string]string{"sg-1": tcp(3306, 3306, "0.0.0.0/0")}
	fine := database{name: "fine", private: true, encrypted: true, rules: rules}
	bad := database{name: "bad", rules: rules}
	aurora := database{name: "a-1", engine: "aurora-mysql", cluster: "it's c", rules: rules}
	member := database{name: "m-1", engine: "postgres", cluster: "multi", rules: rules}
	for _, c := range []struct {
		name, control string
		d             database
		text          string
		details       []string
	}{
		{"not public", public, fine, mismatch, []string{"db:fine", "not made from this snapshot"}},
		{"encrypted", encrypt, fine, mismatch, []string{"db:fine", "not made from this snapshot"}},
		{"Aurora, maybe encrypted", encrypt, aurora, mismatch, []string{"db:a-1", "not made from this snapshot"}},
		{"not in the snapshot", public, database{name: "gone"}, "Take a new snapshot: this database is not in this one", []string{"db:gone", "not in the snapshot"}},
		{"unknown control", "CTL.X", bad, "Fix this one by hand: there is no ready fix for it", []string{"CTL.X"}},
		{"incomplete, not Aurora", incomplete, bad, "Fix this one by hand: there is no ready fix for it", []string{incomplete}},
		{"incomplete, Aurora", incomplete, aurora, "Check its cluster: the snapshot can't tell if it's encrypted",
			[]string{`"sse-rds": it is encrypted with a key that AWS owns`, `"sse-kms": it is encrypted with a KMS key`, `"none": it isn't encrypted`, "null"}},
		// AWS lets nobody modify the instances of a Multi-AZ DB cluster, and its three ways don't apply to one.
		{"public, in a Multi-AZ DB cluster", public, member, "Turn off public access of its cluster in the AWS console", []string{"Multi-AZ DB cluster multi", "outside the VPC"}},
		{"not encrypted, in a Multi-AZ DB cluster", encrypt, member, "Move the data to a new, encrypted cluster", []string{"Multi-AZ DB cluster multi", "don't apply"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			rows := []database{{name: "beside", rules: rules}}
			if c.d.name != "gone" {
				rows = append(rows, c.d)
			}
			fix := remediate(t, snapshot(t, rows...), finding(c.d.arn(), c.control))[0]
			if want := (Fix{Database: c.d.arn(), Control: c.control, NoFix: c.text, Details: fix.Details}); !reflect.DeepEqual(fix, want) {
				t.Fatalf("got %+v\nwant %+v", fix, want)
			}
			t.Logf("%s\n%s", fix.NoFix, fix.Details)
			checkWording(t, fix)
			for _, w := range c.details {
				if !strings.Contains(fix.Details, w) {
					t.Errorf("no %q in: %s", w, fix.Details)
				}
			}
			if c.control == incomplete && c.d.name == aurora.name {
				_, line, _ := strings.Cut(fix.Details, "`")
				line, _, _ = strings.Cut(line, "`")
				// json, because text shows a missing value as None
				want := []string{"rds", "describe-db-clusters", "--region", "us-east-1", "--db-cluster-identifier", aurora.cluster, "--query", "DBClusters[0].StorageEncryptionType", "--output", "json"}
				if got := args(t, line); !slices.Equal(got, want) {
					t.Errorf("\n got %q\nwant %q", got, want)
				}
			}
		})
	}
}

// That option also applies every other waiting change, which can take the
// database down. Nothing in the package may write it.
func TestNeverAppliesOtherChanges(t *testing.T) {
	for name, text := range map[string]string{"catalog.sql": catalogSQL, "rules.sql": rulesSQL} {
		if strings.Contains(text, "apply-immediately") {
			t.Errorf("%s has --apply-immediately", name)
		}
	}
}

// A value transform can't read is its error, not a guess and not a NoFix.
func TestUnreadable(t *testing.T) {
	d := database{name: "x", engine: "neptune", rules: map[string]string{"sg-1": " "}}
	if _, err := Remediate(t.Context(), snapshot(t, d), []stave.Finding{finding(d.arn(), public)}); err == nil || !strings.Contains(err.Error(), "E_ENGINE_UNKNOWN") {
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
	rules := map[string]string{"sg-1": tcp(3306, 3306, "0.0.0.0/0")}
	a, b := database{name: "a", rules: rules}, database{name: `it's $(false)`, rules: rules}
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
	findings := []stave.Finding{finding(b.arn(), public), finding("gone", public), finding(a.arn(), encrypt), finding(a.arn(), public)}
	hasFix := []bool{true, false, false, true}
	fixes := remediate(t, db, findings...)
	for i, f := range findings {
		fix := fixes[i]
		if fix.Database != string(f.AssetID) || fix.Control != string(f.ControlID) || fix.Details == "" || (fix.NoFix == "") != hasFix[i] || (len(fix.Commands) == 1) != hasFix[i] {
			t.Errorf("%d: got %+v", i, fix)
		}
		if alone := remediate(t, db, f)[0]; !reflect.DeepEqual(alone, fix) {
			t.Errorf("%d: asked alone\n got %+v\nwant %+v", i, alone, fix)
		}
	}
	for _, line := range []string{fixes[0].Commands[0], fixes[0].Undo[0]} {
		if got := args(t, line); got[5] != b.name {
			t.Errorf("the shell gives %q, want %q", got, b.name)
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
