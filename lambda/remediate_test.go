package lambda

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
	tlambda "github.com/sufield/transform/lambda"
	_ "modernc.org/sqlite"
)

const (
	control    = "CTL.LAMBDA.URL.AUTH.001"
	chain      = "lambda_public_exposure"
	incomplete = "CTL.LAMBDA.INCOMPLETE.001" // on every function, fixed or not: transform doesn't write what the other controls read

	account = "111122223333"

	none = "NONE"
	iam  = "AWS_IAM"

	open       = string(tlambda.Open)
	notCertain = string(tlambda.NotCertain)
	notOpen    = string(tlambda.NotOpen)
)

// whys is the whole Why for each Access.
var whys = map[string]string{
	open:       "Anyone on the internet can run this function.",
	notCertain: "Its policy may let anyone in. The snapshot can't tell.",
	notOpen:    "Its policy keeps callers out now, so one change to the policy would make it public.",
}

// url is one function URL: auth is its AuthType, "" for no URL, and access is
// what the policy beside it makes of it. qualifier is "" for the function itself.
type url struct{ qualifier, auth, access string }

// fn is one function. The first of urls may be its own; the others are of aliases.
type fn struct {
	name, partition, region string
	urls                    []url
}

func (f fn) arn() string {
	return "arn:" + or(f.partition, "aws") + ":lambda:" + or(f.region, "us-east-1") + ":" + account + ":function:" + f.name
}

func or(s, usual string) string {
	if s == "" {
		return usual
	}
	return s
}

func config(auth string) any {
	if auth == "" {
		return nil
	}
	return `{"AuthType":"` + auth + `","FunctionUrl":"https://abc.lambda-url.us-east-1.on.aws/","Cors":{"AllowOrigins":["*"]},"InvokeMode":"BUFFERED"}`
}

// policy gives anyone both permissions, only the first one, or has nothing for them.
func policy(access, arn string) any {
	first := `{"Sid":"FunctionURLAllowPublicAccess","Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunctionUrl","Resource":"` + arn + `","Condition":{"StringEquals":{"lambda:FunctionUrlAuthType":"NONE"}}}`
	second := `{"Sid":"FunctionURLAllowInvokeAction","Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunction","Resource":"` + arn + `","Condition":{"Bool":{"lambda:InvokedViaFunctionUrl":"true"}}}`
	switch access {
	case open:
		first += "," + second
	case notCertain:
	default:
		return nil
	}
	return `{"Version":"2012-10-17","Id":"default","Statement":[` + first + `]}`
}

func fill(t *testing.T, db *sql.DB, functions ...fn) *sql.DB {
	t.Helper()
	do := func(q string, args ...any) {
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	do("CREATE TABLE lambda_function (" + strings.Join(tlambda.Tables["lambda_function"], ", ") + ")")
	do("CREATE TABLE lambda_alias (" + strings.Join(tlambda.Tables["lambda_alias"], ", ") + ")")
	do(tlambda.MetaDDL("main"))
	do(`INSERT INTO _snapshot_meta (captured_at, account_id, plugin_version, schema_version) VALUES ('2026-12-26T00:00:00Z', ?, 'test', ?)`, account, tlambda.SchemaVersion)
	for _, f := range functions {
		own, aliases := url{}, f.urls
		if len(aliases) > 0 && aliases[0].qualifier == "" {
			own, aliases = aliases[0], aliases[1:]
		}
		region := or(f.region, "us-east-1")
		do(`INSERT INTO lambda_function (name, arn, account_id, region, url_config, policy) VALUES (?, ?, ?, ?, ?, ?)`,
			f.name, f.arn(), account, region, config(own.auth), policy(own.access, f.arn()))
		for _, a := range aliases {
			arn := f.arn() + ":" + a.qualifier
			do(`INSERT INTO lambda_alias (name, function_name, alias_arn, account_id, region, url_config, policy) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				a.qualifier, f.name, arn, account, region, config(a.auth), policy(a.access, arn))
		}
	}
	return db
}

func snapshot(t *testing.T, functions ...fn) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return fill(t, db, functions...)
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

// words is what a command on one URL must give the aws program.
func words(f fn, qualifier, command string, rest ...string) []string {
	w := []string{"lambda", command, "--region", or(f.region, "us-east-1"), "--function-name", f.name}
	if qualifier != "" {
		w = append(w, "--qualifier", qualifier)
	}
	return append(w, rest...)
}

// run changes the snapshot the way each command would change AWS: only the
// AuthType of one URL that exists. Any other command fails.
func run(t *testing.T, db *sql.DB, commands []string) {
	t.Helper()
	for _, c := range commands {
		a := args(t, c)
		if (len(a) != 8 && len(a) != 10) || a[0] != "lambda" || a[1] != "update-function-url-config" || a[2] != "--region" || a[4] != "--function-name" || a[len(a)-2] != "--auth-type" {
			t.Fatalf("unexpected command %q", a)
		}
		q, on := `UPDATE lambda_function SET url_config = json_set(url_config, '$.AuthType', ?) WHERE url_config IS NOT NULL AND region = ? AND name = ?`, []any{a[len(a)-1], a[3], a[5]}
		if len(a) == 10 {
			if a[6] != "--qualifier" {
				t.Fatalf("unexpected command %q", a)
			}
			q, on = `UPDATE lambda_alias SET url_config = json_set(url_config, '$.AuthType', ?) WHERE url_config IS NOT NULL AND region = ? AND function_name = ? AND name = ?`, append(on, a[7])
		}
		r, err := db.Exec(q, on...)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := r.RowsAffected(); n != 1 {
			t.Fatalf("%s changed %d URLs, want 1", c, n)
		}
	}
}

// result is what transform and Stave conclude about one function.
type result struct {
	findings  []stave.Finding // of control
	controls  []string        // of every finding, sorted; chains included
	undecided bool            // whether Stave could not decide control
	urls      []tlambda.URL
}

// conclude returns the result of every function, by ARN.
func conclude(t *testing.T, db *sql.DB) map[string]result {
	t.Helper()
	snap, err := tlambda.Transform(t.Context(), db, tlambda.Options{CollectedBy: "arn:aws:iam::" + account + ":user/reader"})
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
	var doc struct{ Assets []struct{ ID string } }
	if err := json.Unmarshal(observation, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]result{}
	for _, asset := range doc.Assets {
		one := result{urls: snap.URLs(asset.ID)}
		for _, f := range a.Findings {
			if string(f.AssetID) == asset.ID {
				one.controls = append(one.controls, string(f.ControlID))
				if f.ControlID == control {
					one.findings = append(one.findings, f)
				}
			}
		}
		for _, f := range a.ChainFindings {
			if string(f.AssetID) == asset.ID {
				one.controls = append(one.controls, string(f.ChainID))
			}
		}
		for _, f := range a.Indeterminate { // others need data that the snapshot never has
			one.undecided = one.undecided || string(f.AssetID) == asset.ID && f.ControlID == control
		}
		slices.Sort(one.controls)
		out[asset.ID] = one
	}
	return out
}

func captured(t *testing.T, db *sql.DB) string {
	t.Helper()
	b, err := tlambda.Captured(t.Context(), db)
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

func finding(function, control string) stave.Finding {
	return stave.Finding{AssetID: stave.AssetID(function), ControlID: stave.ControlID(control)}
}

// Each fix on data, in all three partitions: before, after the fix, after Undo.
// All functions are in one snapshot, because Stave takes seconds for each run.
func TestFix(t *testing.T) {
	type row struct {
		name  string
		urls  []url
		worst string   // the Access that Why is about
		fixed []string // the qualifiers of the URLs to fix, in order
	}
	rows := []row{
		{"function URL, open", []url{{"", none, open}}, open, []string{""}},
		{"function URL, not certain", []url{{"", none, notCertain}}, notCertain, []string{""}},
		{"function URL, not open", []url{{"", none, notOpen}}, notOpen, []string{""}},
		{"alias URL, open", []url{{"prod", none, open}}, open, []string{"prod"}},
		{"alias URL, not certain", []url{{"prod", none, notCertain}}, notCertain, []string{"prod"}},
		{"alias URL, not open", []url{{"prod", none, notOpen}}, notOpen, []string{"prod"}},
		{"both, open", []url{{"", none, open}, {"prod", none, open}}, open, []string{"", "prod"}},
		{"both, the alias is more open", []url{{"", none, notOpen}, {"prod", none, open}}, open, []string{"", "prod"}},
		{"both, the function is more open", []url{{"", none, open}, {"prod", none, notCertain}}, open, []string{"", "prod"}},
		{"NONE beside an alias with AWS_IAM", []url{{"", none, open}, {"prod", iam, open}}, open, []string{""}},
		{"AWS_IAM beside an alias with NONE", []url{{"", iam, notOpen}, {"prod", none, notOpen}}, notOpen, []string{"prod"}},
		{"the open one has AWS_IAM already", []url{{"", none, notOpen}, {"blue", iam, open}, {"prod", none, notCertain}}, notCertain, []string{"", "prod"}},
	}
	type check struct {
		row
		f fn
	}
	var checks []check
	var functions, others []fn
	for _, p := range []struct{ partition, region string }{{"aws", "eu-west-1"}, {"aws-us-gov", "us-gov-west-1"}, {"aws-cn", "cn-north-1"}} {
		for i, c := range rows {
			f := fn{"web" + strconv.Itoa(i), p.partition, p.region, c.urls}
			checks, functions = append(checks, check{c, f}), append(functions, f)
		}
		others = append(others, fn{"other", p.partition, p.region, []url{{"", none, open}, {"prod", none, open}}}) // never fixed
	}
	db := snapshot(t, append(functions, others...)...)
	start := captured(t, db)
	before := conclude(t, db)
	fixes := map[string]Fix{}
	for _, c := range checks {
		if n := len(before[c.f.arn()].findings); n != 1 {
			t.Fatalf("%s, %s: %d findings before, want 1", c.name, c.f.arn(), n)
		}
		fixes[c.f.arn()] = remediate(t, db, before[c.f.arn()].findings...)[0]
	}
	if captured(t, db) != start {
		t.Fatal("Remediate changed the snapshot")
	}
	for _, c := range checks {
		run(t, db, fixes[c.f.arn()].Commands)
	}
	after, fixed := conclude(t, db), captured(t, db)
	// What the snapshot must be now: the fixed URLs with AWS_IAM, and all else as it was.
	want := slices.Clone(functions)
	for i := range want {
		want[i].urls = slices.Clone(want[i].urls)
		for j := range want[i].urls {
			want[i].urls[j].auth = iam
		}
	}
	if fixed != captured(t, snapshot(t, append(want, others...)...)) {
		t.Error("the fixes changed more or less than the AuthType of the URLs with NONE")
	}
	for _, c := range checks {
		run(t, db, fixes[c.f.arn()].Undo)
	}
	undone := conclude(t, db)
	if captured(t, db) != start {
		t.Error("Undo didn't restore the snapshot exactly")
	}
	bad := []string{incomplete, control, chain}
	for _, o := range others {
		if !slices.Equal(before[o.arn()].controls, bad) || !reflect.DeepEqual(after[o.arn()].controls, bad) {
			t.Errorf("%s: %v, then %v, want %v", o.arn(), before[o.arn()].controls, after[o.arn()].controls, bad)
		}
	}

	for _, c := range checks {
		t.Run(c.name+", "+c.f.partition, func(t *testing.T) {
			f, fix := c.f, fixes[c.f.arn()]
			for _, r := range []struct {
				when string
				result
				want []string
			}{{"before", before[f.arn()], bad}, {"after the fix", after[f.arn()], []string{incomplete}}, {"after Undo", undone[f.arn()], bad}} {
				t.Logf("%s: findings %v, want %v, URLs %v", r.when, r.controls, r.want, r.urls)
				if !slices.Equal(r.controls, r.want) || r.undecided {
					t.Errorf("%s: findings %v, want %v; undecided %v, want false", r.when, r.controls, r.want, r.undecided)
				}
			}
			var urls []url
			for _, u := range before[f.arn()].urls {
				urls = append(urls, url{u.Qualifier, u.AuthType, string(u.Access)})
			}
			for _, u := range c.urls { // the row says what it means to test
				if !slices.Contains(urls, u) {
					t.Errorf("transform says %v, want %v", urls, c.urls)
				}
			}

			if fix.Function != f.arn() || fix.Control != control || fix.NoFix != "" || len(fix.Affects) != 0 {
				t.Fatalf("got %+v", fix)
			}
			checkWording(t, fix)
			if fix.Problem != "This function has a URL that doesn't ask for a login" || fix.Why != whys[c.worst] {
				t.Errorf("got %q, %q, want %q", fix.Problem, fix.Why, whys[c.worst])
			}
			if len(fix.Commands) != len(c.fixed) || len(fix.Undo) != len(c.fixed) {
				t.Fatalf("Commands %q, Undo %q, want one each for %q", fix.Commands, fix.Undo, c.fixed)
			}
			var policies []string // the notes that show one
			for _, n := range fix.Notes {
				if _, command, ok := strings.Cut(n, ": aws "); ok {
					policies = append(policies, "aws "+command)
				}
			}
			if len(policies) != len(c.fixed) {
				t.Fatalf("policy commands %q, want one for each of %q", policies, c.fixed)
			}
			for i, q := range c.fixed {
				for _, l := range []struct {
					line string
					want []string
				}{
					{fix.Commands[i], words(f, q, "update-function-url-config", "--auth-type", iam)},
					{fix.Undo[i], words(f, q, "update-function-url-config", "--auth-type", none)},
					{policies[i], words(f, q, "get-policy", "--query", "Policy", "--output", "text")},
				} {
					if got := args(t, l.line); !slices.Equal(got, l.want) {
						t.Errorf("\n got %q\nwant %q", got, l.want)
					}
				}
			}
			for _, u := range c.urls {
				name := "The function's own URL"
				if u.qualifier != "" {
					name = "The URL of alias " + u.qualifier
				}
				text := map[string]string{open: ": anyone on the internet can run this function.", notCertain: ": its policy may let anyone in", notOpen: ": its policy, or the lack of one, keeps callers out now"}[u.access]
				if u.auth == iam {
					text = " already has AWS_IAM"
				}
				if !strings.Contains(fix.Details, name+text) {
					t.Errorf("no %q in Details: %s", name+text, fix.Details)
				}
			}
			if public := slices.Contains(fix.Notes, "Undo makes this function public again."); public != (c.worst == open) {
				t.Errorf("Access %s, Notes %q", c.worst, fix.Notes)
			}
			if len(fix.Before) != 1 || !strings.Contains(fix.Before[0].Text, "a browser, a webhook or another service") || !strings.Contains(fix.Before[0].Text, "stop") {
				t.Errorf("Before is %+v", fix.Before)
			}
		})
	}
}

// One fix, whole.
func TestText(t *testing.T) {
	f := fn{name: "web", urls: []url{{"", none, open}, {"prod", none, open}}}
	fix := remediate(t, snapshot(t, f), finding(f.arn(), control))[0]
	t.Logf("%s", show(fix))
	want := Fix{
		Function: f.arn(), Control: control,
		Problem: "This function has a URL that doesn't ask for a login",
		Why:     "Anyone on the internet can run this function.",
		Before: []Step{{"Check whether a browser, a webhook or another service calls one of these 2 URLs without signing its requests. " +
			"Go if none does. If one does, stop: it will get an error.", ""}},
		Commands: []string{
			"aws lambda update-function-url-config --region us-east-1 --function-name web --auth-type AWS_IAM",
			"aws lambda update-function-url-config --region us-east-1 --function-name web --qualifier prod --auth-type AWS_IAM",
		},
		Undo: []string{
			"aws lambda update-function-url-config --region us-east-1 --function-name web --auth-type NONE",
			"aws lambda update-function-url-config --region us-east-1 --function-name web --qualifier prod --auth-type NONE",
		},
		Notes: []string{
			"After the fix, callers must sign their requests and have permission.",
			"The fix doesn't change the policy. It may still let another AWS account in.",
			"That can happen if it lets everyone in without lambda:FunctionUrlAuthType NONE.",
			"To see the policy of the function: aws lambda get-policy --region us-east-1 --function-name web --query Policy --output text",
			"To see the policy of alias prod: aws lambda get-policy --region us-east-1 --function-name web --qualifier prod --query Policy --output text",
			"Undo makes this function public again.",
			"Made from a snapshot taken at 2026-12-26T00:00:00Z.",
			"Take a new one if this function has changed since.",
		},
		Details: fix.Details,
	}
	if !reflect.DeepEqual(fix, want) {
		t.Errorf("got\n%s\nwant\n%s", show(fix), show(want))
	}
	for _, w := range []string{"Function web in us-east-1", "without the condition lambda:FunctionUrlAuthType NONE, someone with another AWS account may still be able to call the function",
		"with the condition lambda:InvokedViaFunctionUrl instead: that one alone lets nobody in", // else the note would be a false alarm on the policy that AWS writes
		"`aws lambda get-function-url-config --region us-east-1 --function-name web`, `aws lambda get-function-url-config --region us-east-1 --function-name web --qualifier prod`"} {
		if !strings.Contains(fix.Details, w) {
			t.Errorf("no %q in Details: %s", w, fix.Details)
		}
	}
}

func TestNoFix(t *testing.T) {
	bad := fn{name: "web", urls: []url{{"", none, open}}}
	const mismatch = "Take a new snapshot: this one doesn't show this problem"
	for _, c := range []struct {
		name, control string
		function      fn
		text          string
		details       []string
	}{
		{"no URL", control, fn{name: "shut"}, mismatch, []string{"function:shut", "not made from this snapshot"}},
		{"only AWS_IAM", control, fn{name: "shut", urls: []url{{"", iam, open}, {"prod", iam, open}}}, mismatch, []string{"function:shut", "not made from this snapshot"}},
		{"not in the snapshot", control, fn{name: "gone"}, "Take a new snapshot: this function is not in this one", []string{"function:gone", "not in the snapshot"}},
		{"unknown control", incomplete, bad, "Fix this one by hand: there is no ready fix for it", []string{incomplete}},
	} {
		t.Run(c.name, func(t *testing.T) {
			rows := []fn{{name: "fine"}}
			if c.function.name != "gone" {
				rows = append(rows, c.function)
			}
			fix := remediate(t, snapshot(t, rows...), finding(c.function.arn(), c.control))[0]
			if want := (Fix{Function: c.function.arn(), Control: c.control, NoFix: c.text, Details: fix.Details}); !reflect.DeepEqual(fix, want) {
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
	f := fn{name: "web", urls: []url{{"", "COGNITO", open}}}
	if _, err := Remediate(t.Context(), snapshot(t, f), []stave.Finding{finding(f.arn(), control)}); err == nil || !strings.Contains(err.Error(), "E_URL_AUTH_TYPE_UNKNOWN") {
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
	a, b := fn{name: "web", urls: []url{{"", none, open}}}, fn{name: `it's $(false)`, urls: []url{{`a 'b' *`, none, open}}}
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
	findings := []stave.Finding{finding(b.arn(), control), finding("gone", control), finding(a.arn(), "CTL.X"), finding(a.arn(), control)}
	hasFix := []bool{true, false, false, true}
	fixes := remediate(t, db, findings...)
	for i, f := range findings {
		fix := fixes[i]
		if fix.Function != string(f.AssetID) || fix.Control != string(f.ControlID) || fix.Details == "" || (fix.NoFix == "") != hasFix[i] || (len(fix.Commands) == 1) != hasFix[i] {
			t.Errorf("%d: got %+v", i, fix)
		}
		if alone := remediate(t, db, f)[0]; !reflect.DeepEqual(alone, fix) {
			t.Errorf("%d: asked alone\n got %+v\nwant %+v", i, alone, fix)
		}
	}
	for _, line := range []string{fixes[0].Commands[0], fixes[0].Undo[0]} {
		if got := args(t, line); got[5] != b.name || got[7] != b.urls[0].qualifier {
			t.Errorf("the shell gives %q, want %q and %q", got, b.name, b.urls[0].qualifier)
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
