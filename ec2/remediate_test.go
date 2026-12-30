package ec2

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/sufield/stave/pkg/stave"
	tec2 "github.com/sufield/transform/ec2"
	_ "modernc.org/sqlite"
)

const (
	imds   = "CTL.EC2.IMDSV2.001"
	public = "CTL.EC2.PUBLIC.001"
	chain  = "ec2_public_credential_exposure"
)

// inst is one instance; the zero value of each field but id is the usual one.
type inst struct {
	id, region, partition, state, ip, profile, metadata string
}

func (i inst) arn() string {
	return "arn:" + or(i.partition, "aws") + ":ec2:" + or(i.region, "us-east-1") + ":111122223333:instance/" + i.id
}

func or(s, usual string) string {
	if s == "" {
		return usual
	}
	return s
}

// options is MetadataOptions as DescribeInstances returns it; hop 0 leaves the hop limit out.
func options(tokens, endpoint string, hop int) string {
	m := map[string]any{"HttpTokens": tokens, "HttpEndpoint": endpoint}
	if hop > 0 {
		m["HttpPutResponseHopLimit"] = hop
	}
	b, _ := json.Marshal(m)
	return string(b)
}

const profile = "arn:aws:iam::111122223333:instance-profile/web"

var (
	exposed = inst{id: "i-0a1", ip: "203.0.113.1", profile: profile, metadata: options("optional", "enabled", 2)}
	plain   = inst{id: "i-0b2", metadata: options("optional", "enabled", 2)}
)

func with(i inst, change func(*inst)) inst {
	change(&i)
	return i
}

func fill(t *testing.T, db *sql.DB, instances ...inst) *sql.DB {
	t.Helper()
	do := func(q string, args ...any) {
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	do("CREATE TABLE ec2_instance (" + strings.Join(tec2.Tables["ec2_instance"], " TEXT, ") + " TEXT)")
	do(tec2.MetaDDL("main"))
	do(`INSERT INTO _snapshot_meta (captured_at, account_id, plugin_version, schema_version) VALUES ('2026-12-26T00:00:00Z', '111122223333', 'test', ?)`, tec2.SchemaVersion)
	for _, i := range instances {
		do(`INSERT INTO ec2_instance (instance_id, arn, account_id, region, state, public_ip, network_interfaces, metadata_options, instance_profile_arn)
			VALUES (?, ?, '111122223333', ?, ?, nullif(?, ''), '[{"NetworkInterfaceId":"eni-1"}]', ?, nullif(?, ''))`,
			i.id, i.arn(), or(i.region, "us-east-1"), or(i.state, "running"), i.ip, i.metadata, i.profile)
	}
	return db
}

func snapshot(t *testing.T, instances ...inst) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return fill(t, db, instances...)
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

// run changes the snapshot the way each command would change AWS. Any flag
// but these three, such as one for the endpoint or the hop limit, fails.
func run(t *testing.T, db *sql.DB, commands []string) {
	t.Helper()
	for _, c := range commands {
		a := args(t, c)
		if len(a) != 8 || a[0] != "ec2" || a[1] != "modify-instance-metadata-options" ||
			a[2] != "--region" || a[4] != "--instance-id" || a[6] != "--http-tokens" {
			t.Fatalf("unexpected command %q", a)
		}
		r, err := db.Exec(`UPDATE ec2_instance SET metadata_options = json_set(metadata_options, '$.HttpTokens', ?) WHERE region = ? AND instance_id = ?`, a[7], a[3], a[5])
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := r.RowsAffected(); n != 1 {
			t.Fatalf("%s changed %d instances, want 1", c, n)
		}
	}
}

// findings is what Stave concludes from the snapshot, chains included.
func findings(t *testing.T, db *sql.DB) []string {
	t.Helper()
	snap, err := tec2.Transform(t.Context(), db, tec2.Options{CollectedBy: "arn:aws:iam::111122223333:user/reader"})
	if err != nil {
		t.Fatal(err)
	}
	r, err := snap.Reader()
	if err != nil {
		t.Fatal(err)
	}
	a, err := stave.Apply(t.Context(), stave.Config{Snapshot: r, EvalTime: time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range a.Findings {
		out = append(out, string(f.ControlID)+" "+string(f.AssetID))
	}
	for _, f := range a.ChainFindings {
		out = append(out, string(f.ChainID)+" "+string(f.AssetID))
	}
	slices.Sort(out)
	return out
}

func captured(t *testing.T, db *sql.DB) string {
	t.Helper()
	b, err := tec2.Captured(t.Context(), db)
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

// says maps each warning in Details to a phrase only it has.
var says = map[string]string{
	"W1": "MetadataNoToken", "W2": "hop limit", "W3": "Auto Scaling group", "W4": "already stolen", "W5": "take a new snapshot",
}

func TestFix(t *testing.T) {
	for _, c := range []struct {
		name     string
		instance inst
		warnings string
		summary  []string // phrases it has
		not      []string // and has not
	}{
		{"public, has a profile", exposed, "W1 W3 W4 W5", []string{"i-0a1", "profile, web,", "public IP", "Which ports are open wasn't checked"}, []string{"no role keys"}},
		{"private, no profile", plain, "W1 W3 W5", []string{"no role keys to steal today", "if a role were added"}, []string{"public IP"}},
		{"private, has a profile", with(exposed, func(i *inst) { i.ip = "" }), "W1 W3 W4 W5", []string{"web"}, []string{"public IP", "no role keys"}},
		{"public, no profile", with(plain, func(i *inst) { i.ip = "203.0.113.1" }), "W1 W3 W5", []string{"no role keys", "public IP", "Which ports are open wasn't checked"}, nil},
		{"hop limit 1", with(plain, func(i *inst) { i.metadata = options("optional", "enabled", 1) }), "W1 W2 W3 W5", nil, nil},
		{"hop limit missing", with(plain, func(i *inst) { i.metadata = options("optional", "enabled", 0) }), "W1 W2 W3 W5", nil, nil},
		{"stopped", with(plain, func(i *inst) { i.state = "stopped" }), "W1 W3 W5", nil, nil},
		{"GovCloud", with(exposed, func(i *inst) {
			i.partition, i.region, i.profile = "aws-us-gov", "us-gov-west-1", "arn:aws-us-gov:iam::111122223333:instance-profile/team/web"
		}), "W1 W3 W4 W5", []string{"us-gov-west-1", "team/web"}, nil},
		{"an ID the shell would act on", with(plain, func(i *inst) { i.id = `i-$(false)'"; *` }), "W1 W3 W5", nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			// the same ID in another region must stay as it is
			other := with(plain, func(i *inst) { i.id, i.region = c.instance.id, "eu-west-1" })
			db := snapshot(t, c.instance, other)
			before := captured(t, db)
			fix := remedy(t, db, c.instance, imds)
			if captured(t, db) != before {
				t.Error("Remediate changed the snapshot")
			}
			t.Logf("%s", show(fix))

			region := or(c.instance.region, "us-east-1")
			if fix.Instance != c.instance.arn() || fix.Control != imds || len(fix.Commands) != 1 || len(fix.Undo) != 1 || len(fix.Affects) != 0 {
				t.Fatalf("got %+v", fix)
			}
			for tokens, line := range map[string]string{"required": fix.Commands[0], "optional": fix.Undo[0]} {
				want := []string{"ec2", "modify-instance-metadata-options", "--region", region, "--instance-id", c.instance.id, "--http-tokens", tokens}
				if got := args(t, line); !slices.Equal(got, want) {
					t.Errorf("command\n got %q\nwant %q", got, want)
				}
			}
			short(t, "Problem", fix.Problem, 60)
			short(t, "Why", fix.Why, 120)
			role := path.Base(c.instance.profile)
			if c.instance.profile == "" {
				role = ""
			}
			if fix.Role != role {
				t.Errorf("role %q, want %q", fix.Role, role)
			}
			for _, text := range []string{fix.Problem, fix.Why} {
				if strings.Contains(strings.ToLower(text), "no role keys to steal today") != (role == "") {
					t.Errorf("role %q, but it says %q", role, text)
				}
			}
			if strings.Contains(fix.Why, "to whoever can reach the server.") != (c.instance.ip != "") {
				t.Errorf("public IP %q, but Why is %q", c.instance.ip, fix.Why)
			}
			if strings.Contains(show(fix), "internet") { // the snapshot has no open ports
				t.Errorf("it says who on the internet gets in: %s", show(fix))
			}
			// Before is W1 and W2; every other warning is a note
			steps := []string{"every Sum is 0"}
			if strings.Contains(c.warnings, "W2") {
				steps = append(steps, "containers")
			}
			if len(fix.Before) != len(steps) {
				t.Fatalf("Before is %q, want %d steps", fix.Before, len(steps))
			}
			for i, s := range fix.Before {
				short(t, "Before", s.Text, 0)
				if !strings.Contains(s.Text, steps[i]) || !strings.Contains(s.Text, "Go if") ||
					strings.Contains(s.Command, "arn:") || strings.Contains(s.Command, "CTL.") {
					t.Errorf("Before step %d is %q, want %q and what means go", i, s, steps[i])
				}
			}
			notes := []string{"Auto Scaling group", "stolen keys", "Made from a snapshot taken at 2026-12-26T00:00:00Z.", "Take a new one if this server has changed since."}
			if role == "" {
				notes = slices.Delete(notes, 1, 2)
			}
			if len(fix.Notes) != len(notes) {
				t.Fatalf("Notes are %q, want %q", fix.Notes, notes)
			}
			for i, n := range fix.Notes {
				short(t, "Notes", n, 80)
				if !strings.Contains(n, notes[i]) {
					t.Errorf("note %d is %q, want %q", i, n, notes[i])
				}
			}

			paragraphs := strings.Split(fix.Details, "\n\n") // the summary, then the warnings
			summary, warnings := paragraphs[0], paragraphs[1:]
			for _, p := range c.summary {
				if !strings.Contains(summary, p) {
					t.Errorf("summary has no %q: %s", p, summary)
				}
			}
			for _, p := range c.not {
				if strings.Contains(summary, p) {
					t.Errorf("summary has %q: %s", p, summary)
				}
			}
			var got []string
			for _, w := range warnings {
				for id, phrase := range says {
					if strings.Contains(w, phrase) {
						got = append(got, id)
					}
				}
			}
			if strings.Join(got, " ") != c.warnings || len(got) != len(warnings) {
				t.Errorf("warnings %v, want %s: %q", got, c.warnings, warnings)
			}

			// on a copy: before, after the fix, after Undo
			clone := snapshot(t, c.instance, other)
			was := findings(t, clone)
			gone := []string{imds + " " + c.instance.arn()}
			if c.instance.ip != "" {
				gone = append(gone, chain+" "+c.instance.arn())
			}
			for _, f := range gone {
				if !slices.Contains(was, f) {
					t.Fatalf("before the fix: no %s in %v", f, was)
				}
			}
			run(t, clone, fix.Commands)
			want := slices.DeleteFunc(slices.Clone(was), func(f string) bool { return slices.Contains(gone, f) })
			if now := findings(t, clone); !slices.Equal(now, want) {
				t.Errorf("after the fix\n got %v\nwant %v", now, want)
			}
			run(t, clone, fix.Undo)
			if now := findings(t, clone); !slices.Equal(now, was) {
				t.Errorf("after Undo\n got %v\nwant %v", now, was)
			}
		})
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

// The commands are exactly these. Those inside Details are for this instance
// and region, and the metric is read over the 14 days before the snapshot.
func TestCommands(t *testing.T) {
	fix := remedy(t, snapshot(t, exposed), exposed, imds)
	const modify = "aws ec2 modify-instance-metadata-options --region us-east-1 --instance-id i-0a1 --http-tokens "
	if !slices.Equal(fix.Commands, []string{modify + "required"}) || !slices.Equal(fix.Undo, []string{modify + "optional"}) {
		t.Errorf("commands %q, undo %q", fix.Commands, fix.Undo)
	}
	var got [][]string
	for _, m := range regexp.MustCompile("`(aws [^`]*)`").FindAllStringSubmatch(fix.Details, -1) {
		got = append(got, args(t, m[1]))
	}
	want := [][]string{
		{"cloudwatch", "get-metric-statistics", "--region", "us-east-1", "--namespace", "AWS/EC2", "--metric-name", "MetadataNoToken",
			"--dimensions", "Name=InstanceId,Value=i-0a1", "--start-time", "2026-12-12T00:00:00Z", "--end-time", "2026-12-26T00:00:00Z",
			"--period", "86400", "--statistics", "Sum"},
		{"ec2", "describe-instances", "--region", "us-east-1", "--instance-ids", "i-0a1", "--query", "Reservations[].Instances[].MetadataOptions"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
	// the same checks as steps; a missing hop limit is looked up, a known one isn't
	missing := with(exposed, func(i *inst) { i.metadata = options("optional", "enabled", 0) })
	one := with(exposed, func(i *inst) { i.metadata = options("optional", "enabled", 1) })
	for _, c := range []struct {
		instance inst
		want     [][]string
	}{{exposed, want[:1]}, {missing, want}, {one, [][]string{want[0], nil}}} {
		fix := remedy(t, snapshot(t, c.instance), c.instance, imds)
		var got [][]string
		for _, s := range fix.Before {
			if s.Command == "" {
				got = append(got, nil)
			} else {
				got = append(got, args(t, s.Command))
			}
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("Before commands\n got %q\nwant %q", got, c.want)
		}
	}
	if !strings.Contains(fix.Details, "2026-12-26T00:00:00Z. Check") {
		t.Errorf("no capture time in %q", fix.Details)
	}
}

func TestNoFix(t *testing.T) {
	for _, c := range []struct {
		name, control string
		instance      inst
		text          string
		details       []string // phrases it has
	}{
		{"tokens required", imds, with(exposed, func(i *inst) { i.metadata = options("required", "enabled", 2) }), "Nothing to do: this server already requires a token", []string{"i-0a1", "already requires tokens"}},
		{"endpoint disabled", imds, with(exposed, func(i *inst) { i.metadata = options("optional", "disabled", 2) }), "Nothing to do: this server's metadata service is off", []string{"i-0a1", "turned off"}},
		{"terminated", imds, with(exposed, func(i *inst) { i.state = "terminated" }), "Nothing to do: this server is deleted or being deleted", []string{"i-0a1", "is terminated"}},
		{"shutting down", imds, with(exposed, func(i *inst) { i.state = "shutting-down" }), "Nothing to do: this server is deleted or being deleted", []string{"i-0a1", "is shutting-down"}},
		{"not in the snapshot", imds, inst{id: "i-0f9"}, "Take a new snapshot: this server is not in this one", []string{"i-0f9", "not in the snapshot"}},
		{"public IP", public, exposed, "Decide whether this server needs a public IP", []string{"i-0a1", "need a public address", "offline", "a person has to decide", "IMDSv2", "until the address is removed"}},
		{"unknown control", "CTL.EC2.NOPE.001", exposed, "Fix this one by hand: there is no ready fix for it", []string{"CTL.EC2.NOPE.001"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			rows := []inst{plain}
			if c.instance.metadata != "" {
				rows = append(rows, c.instance)
			}
			fix := remedy(t, snapshot(t, rows...), c.instance, c.control)
			if want := (Fix{Instance: c.instance.arn(), Control: c.control, NoFix: c.text, Details: fix.Details}); !reflect.DeepEqual(fix, want) {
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
	bad := with(exposed, func(i *inst) { i.metadata = options("maybe", "enabled", 2) })
	if _, err := Remediate(t.Context(), snapshot(t, bad), []stave.Finding{finding(bad.arn(), imds)}); err == nil || !strings.Contains(err.Error(), "E_HTTP_TOKENS_UNKNOWN") {
		t.Errorf("got %v", err)
	}
}

func leftover(t *testing.T, db *sql.DB) {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM temp.sqlite_schema`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d TEMP objects left, %v", n, err)
	}
}

// A read-only snapshot works, keeps its bytes, and no TEMP object stays,
// whether the call gives a fix, gives none or is cancelled.
func TestSnapshotUnchanged(t *testing.T) {
	file := filepath.Join(t.TempDir(), "snapshot.db")
	db, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	fill(t, db, exposed, plain)
	db.Close()
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o400); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"?mode=ro", "?mode=ro&immutable=1"} {
		db, err := sql.Open("sqlite", "file:"+file+mode)
		if err != nil {
			t.Fatal(err)
		}
		db.SetMaxOpenConns(1) // so leftover looks at the connection Remediate used
		if fix := remedy(t, db, exposed, imds); fix.NoFix != "" {
			t.Errorf("%s: %s", mode, fix.NoFix)
		}
		leftover(t, db)
		if fix := remedy(t, db, exposed, public); fix.NoFix == "" {
			t.Errorf("%s: want NoFix, got %+v", mode, fix)
		}
		leftover(t, db)
		for i := range 40 { // cancel at 40 different moments of the call
			ctx, cancel := context.WithTimeout(t.Context(), time.Duration(i)*100*time.Microsecond)
			Remediate(ctx, db, []stave.Finding{finding(exposed.arn(), imds)})
			cancel()
			leftover(t, db)
		}
		db.Close()
	}
	after, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("the snapshot's bytes changed")
	}
	if files, _ := os.ReadDir(filepath.Dir(file)); len(files) != 1 {
		t.Error(fmt.Sprint("files left beside the snapshot: ", files))
	}
}

func finding(asset, control string) stave.Finding {
	return stave.Finding{AssetID: stave.AssetID(asset), ControlID: stave.ControlID(control)}
}

// remedy is Remediate for one finding.
func remedy(t *testing.T, db *sql.DB, i inst, control string) Fix {
	t.Helper()
	fixes, err := Remediate(t.Context(), db, []stave.Finding{finding(i.arn(), control)})
	if err != nil {
		t.Fatal(err)
	}
	return fixes[0]
}

// One call, on a read-only snapshot: fixes and NoFixes, each in its finding's
// place, and each what the finding gets when asked alone.
func TestRemediate(t *testing.T) {
	file := filepath.Join(t.TempDir(), "snapshot.db")
	db, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	fill(t, db, exposed, plain)
	db.Close()
	if db, err = sql.Open("sqlite", "file:"+file+"?mode=ro"); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	findings := []stave.Finding{finding(exposed.arn(), public), finding(plain.arn(), imds), finding("i-gone", imds),
		finding(exposed.arn(), imds), finding(exposed.arn(), "CTL.X"), finding(plain.arn(), imds)}
	noFix := []string{"Decide whether this server needs a public IP", "", "Take a new snapshot: this server is not in this one",
		"", "Fix this one by hand: there is no ready fix for it", ""}
	fixes, err := Remediate(t.Context(), db, findings)
	if err != nil || len(fixes) != len(findings) {
		t.Fatalf("got %d fixes for %d findings, %v", len(fixes), len(findings), err)
	}
	for i, f := range findings {
		fix := fixes[i]
		if fix.Instance != string(f.AssetID) || fix.Control != string(f.ControlID) || fix.NoFix != noFix[i] || fix.Details == "" || (len(fix.Commands) == 0) != (noFix[i] != "") {
			t.Errorf("%d: %s %s, want NoFix %q, got %+v", i, f.AssetID, f.ControlID, noFix[i], fix)
		}
		if alone, err := Remediate(t.Context(), db, findings[i:i+1]); err != nil || len(alone) != 1 || !reflect.DeepEqual(alone[0], fix) {
			t.Errorf("%d: asked alone\n got %+v, %v\nwant %+v", i, alone, err, fix)
		}
	}
	if fixes, err := Remediate(t.Context(), db, nil); err != nil || len(fixes) != 0 {
		t.Errorf("no findings: got %+v, %v", fixes, err)
	}
}

// An error about one finding names it. transform doesn't read
// instance_profile_arn, so one that can't be read breaks only the fix.
func TestErrorNamesFinding(t *testing.T) {
	db := snapshot(t, exposed)
	for _, q := range []string{`ALTER TABLE ec2_instance RENAME TO real`,
		`CREATE VIEW ec2_instance AS SELECT instance_id, arn, account_id, region, state, public_ip, network_interfaces, metadata_options,
			json('{' || instance_id) AS instance_profile_arn FROM real`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	fixes, err := Remediate(t.Context(), db, []stave.Finding{finding(exposed.arn(), public), finding(exposed.arn(), imds)})
	if err == nil || fixes != nil || !strings.HasPrefix(err.Error(), "finding "+exposed.arn()+" "+imds+": ") {
		t.Errorf("got %+v, %v", fixes, err)
	}
}
