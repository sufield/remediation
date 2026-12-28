package vpc

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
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
	tvpc "github.com/sufield/transform/vpc"
	_ "modernc.org/sqlite"
)

const (
	ssh     = "CTL.EC2.SG.SSH.INTERNAL.CIDR.001"
	account = "111122223333"
)

// rule is one inbound rule: a peer that gets in on these ports, both 0 for the
// protocol "-1".
type rule struct {
	protocol    string
	from, to    int
	peer        string
	description string
}

func tcp(from, to int, peer string) rule { return rule{"tcp", from, to, peer, ""} }

// permission is the rule as an entry of ip_permissions, the way EC2 returns it.
func (r rule) permission() map[string]any {
	p := map[string]any{"IpProtocol": r.protocol, "FromPort": nil, "ToPort": nil}
	if r.protocol != "-1" {
		p["FromPort"], p["ToPort"] = r.from, r.to
	}
	list, key := "IpRanges", "CidrIp"
	switch {
	case strings.HasPrefix(r.peer, "pl-"):
		list, key = "PrefixListIds", "PrefixListId"
	case strings.HasPrefix(r.peer, "sg-"):
		list, key = "UserIdGroupPairs", "GroupId"
	case strings.Contains(r.peer, ":"):
		list, key = "Ipv6Ranges", "CidrIpv6"
	}
	peer := map[string]any{key: r.peer, "Description": nil}
	if r.description != "" {
		peer["Description"] = r.description
	}
	p[list] = []any{peer}
	return p
}

// permissions is a whole ip_permissions, in an order that doesn't depend on
// the order of rules.
func permissions(rules []rule) string {
	list := []string{}
	for _, r := range rules {
		b, err := json.Marshal(r.permission())
		if err != nil {
			panic(err)
		}
		list = append(list, string(b))
	}
	slices.Sort(list)
	return "[" + strings.Join(list, ",") + "]"
}

// group is one security group, in vpc-prod.
type group struct {
	id, partition, region string
	rules                 []rule
}

func (g group) arn() string {
	return "arn:" + or(g.partition, "aws") + ":ec2:" + or(g.region, "us-east-1") + ":" + account + ":security-group/" + g.id
}

func or(s, usual string) string {
	if s == "" {
		return usual
	}
	return s
}

// network is vpc-prod, 10.20.0.0/16, and what it is connected to: dev and a VPC
// without a name, with routes both ways, and two VPCs of another account, whose
// route tables aren't in the snapshot.
func network() string {
	var q strings.Builder
	vpc := func(id, title, cidr string) {
		fmt.Fprintf(&q, `INSERT INTO vpc (vpc_id, title, cidr_block_association_set) VALUES ('%s', '%s', '[{"CidrBlock":"%s","CidrBlockState":{"State":"associated"}}]');`, id, title, cidr)
	}
	routes := func(id, list string) {
		fmt.Fprintf(&q, `INSERT INTO vpc_route_table (route_table_id, vpc_id, associations, routes) VALUES ('rtb-%s', '%[1]s', '[{"Main":true}]', '[%s]');`, id, list)
	}
	route := func(cidr, peering string) string {
		return `{"DestinationCidrBlock":"` + cidr + `","State":"active","VpcPeeringConnectionId":"` + peering + `"}`
	}
	vpc("vpc-prod", "prod", "10.20.0.0/16")
	var all []string
	for _, p := range []struct{ id, title, cidr, account, region string }{
		{"vpc-dev", "dev", "10.10.0.0/16", account, "us-east-1"},
		{"vpc-noname", "vpc-noname", "10.30.0.0/16", account, "us-east-1"},
		{"vpc-partner1", "", "10.40.0.0/16", "444455556666", "eu-west-1"},
		{"vpc-partner2", "", "10.41.0.0/16", "444455556666", "eu-west-1"},
	} {
		peering := "pcx-" + strings.TrimPrefix(p.id, "vpc-")
		fmt.Fprintf(&q, `INSERT INTO vpc_peering_connection VALUES ('%s', 'active', '%s', '%s', '%s', '[{"CidrBlock":"%s"}]', 'vpc-prod', '%s', 'us-east-1', '[{"CidrBlock":"10.20.0.0/16"}]');`,
			peering, p.id, p.account, p.region, p.cidr, account)
		all = append(all, route(p.cidr, peering))
		if p.title != "" {
			vpc(p.id, p.title, p.cidr)
			routes(p.id, route("10.20.0.0/16", peering))
		}
	}
	routes("vpc-prod", strings.Join(all, ","))
	return q.String()
}

func fill(t *testing.T, db *sql.DB, network string, groups ...group) *sql.DB {
	t.Helper()
	do := func(q string, args ...any) {
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	for table, columns := range tvpc.Tables {
		if table != "_snapshot_meta" {
			do("CREATE TABLE " + table + " (" + strings.Join(columns, ", ") + ")")
		}
	}
	do(tvpc.MetaDDL("main"))
	do(`INSERT INTO _snapshot_meta (captured_at, account_id, plugin_version, schema_version) VALUES ('2026-12-28T00:00:00Z', ?, 'test', ?)`, account, tvpc.SchemaVersion)
	do(network)
	for _, g := range groups {
		do(`INSERT INTO vpc_security_group (group_id, arn, account_id, region, vpc_id, ip_permissions) VALUES (?, ?, ?, ?, 'vpc-prod', ?)`,
			g.id, g.arn(), account, or(g.region, "us-east-1"), permissions(g.rules))
	}
	return db
}

func empty(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return db
}

func snapshot(t *testing.T, groups ...group) *sql.DB {
	t.Helper()
	return fill(t, empty(t), network(), groups...)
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

// revoke and authorize are what the commands on one rule must give the aws program.
func revoke(g group, r rule) []string {
	a := []string{"ec2", "revoke-security-group-ingress", "--region", or(g.region, "us-east-1"), "--group-id", g.id, "--protocol"}
	switch {
	case r.protocol == "-1":
		a = append(a, "all")
	case r.from == r.to:
		a = append(a, "tcp", "--port", strconv.Itoa(r.from))
	default:
		a = append(a, "tcp", "--port", fmt.Sprintf("%d-%d", r.from, r.to))
	}
	return append(a, "--cidr", r.peer)
}

func authorize(g group, r rule) []string {
	ports := ""
	if r.protocol != "-1" {
		ports = fmt.Sprintf(`"FromPort":%d,"ToPort":%d,`, r.from, r.to)
	}
	description := ""
	if r.description != "" {
		b, _ := json.Marshal(r.description)
		description = `,"Description":` + string(b)
	}
	return []string{"ec2", "authorize-security-group-ingress", "--region", or(g.region, "us-east-1"), "--group-id", g.id, "--ip-permissions",
		`[{"IpProtocol":"` + r.protocol + `",` + ports + `"IpRanges":[{"CidrIp":"` + r.peer + `"` + description + `}]}]`}
}

// run changes the snapshot the way each command would change AWS: revoke takes
// away one rule that must exist, authorize adds one that must not. Any other
// command fails.
func run(t *testing.T, db *sql.DB, commands []string) {
	t.Helper()
	for _, c := range commands {
		a := args(t, c)
		if len(a) < 8 || a[0] != "ec2" || a[2] != "--region" || a[4] != "--group-id" {
			t.Fatalf("unexpected command %q", a)
		}
		var text string
		if err := db.QueryRow(`SELECT ip_permissions FROM vpc_security_group WHERE region = ? AND group_id = ?`, a[3], a[5]).Scan(&text); err != nil {
			t.Fatalf("%s: %v", c, err)
		}
		rules := parse(t, text)
		same := func(r rule) func(rule) bool {
			return func(o rule) bool { o.description = r.description; return o == r }
		}
		switch a[1] {
		case "revoke-security-group-ingress":
			var r rule
			for i := 6; i < len(a); i += 2 {
				switch a[i] {
				case "--protocol":
					r.protocol = strings.Replace(a[i+1], "all", "-1", 1)
				case "--port":
					from, to, ok := strings.Cut(a[i+1], "-")
					if !ok {
						to = from
					}
					r.from, _ = strconv.Atoi(from)
					r.to, _ = strconv.Atoi(to)
				case "--cidr":
					r.peer = a[i+1]
				default:
					t.Fatalf("unexpected option %q", a[i])
				}
			}
			n := len(rules)
			if rules = slices.DeleteFunc(rules, same(r)); len(rules) != n-1 {
				t.Fatalf("%s removes %d rules, want 1", c, n-len(rules))
			}
		case "authorize-security-group-ingress":
			if len(a) != 8 || a[6] != "--ip-permissions" {
				t.Fatalf("unexpected command %q", a)
			}
			added := parse(t, a[7])
			if len(added) != 1 || slices.ContainsFunc(rules, same(added[0])) {
				t.Fatalf("%s adds %+v to %+v", c, added, rules)
			}
			rules = append(rules, added...)
		default:
			t.Fatalf("unexpected command %q", a)
		}
		if _, err := db.Exec(`UPDATE vpc_security_group SET ip_permissions = ? WHERE region = ? AND group_id = ?`, permissions(rules), a[3], a[5]); err != nil {
			t.Fatal(err)
		}
	}
}

// parse reads a list of permissions, one rule for each peer.
func parse(t *testing.T, text string) []rule {
	t.Helper()
	var list []struct {
		IpProtocol                                            string
		FromPort, ToPort                                      int
		IpRanges, Ipv6Ranges, PrefixListIds, UserIdGroupPairs []map[string]string
	}
	if err := json.Unmarshal([]byte(text), &list); err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	var rules []rule
	for _, p := range list {
		for _, peer := range slices.Concat(p.IpRanges, p.Ipv6Ranges, p.PrefixListIds, p.UserIdGroupPairs) {
			rules = append(rules, rule{p.IpProtocol, p.FromPort, p.ToPort, peer["CidrIp"] + peer["CidrIpv6"] + peer["PrefixListId"] + peer["GroupId"], peer["Description"]})
		}
	}
	return rules
}

// conclude returns the control or chain of every finding that Stave has on each
// group, by ARN, and "undecided" where it can't tell about the control here.
func conclude(t *testing.T, db *sql.DB) map[string][]string {
	t.Helper()
	snap, err := tvpc.Transform(t.Context(), db, tvpc.Options{CollectedBy: "arn:aws:iam::" + account + ":user/reader"})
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
	for _, f := range a.Indeterminate {
		if f.ControlID == ssh {
			out[string(f.AssetID)] = append(out[string(f.AssetID)], "undecided")
		}
	}
	return out
}

func captured(t *testing.T, db *sql.DB) string {
	t.Helper()
	b, err := tvpc.Captured(t.Context(), db)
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
	for _, never := range []string{"%s", "%!", "443", "can be reached", "is reachable"} { // 443 is not what the finding is about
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
	for _, a := range fix.Affects {
		short(t, "Affects", a, 0)
	}
	for _, n := range fix.Notes {
		short(t, "Notes", n, 80)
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

func finding(group, control string) stave.Finding {
	return stave.Finding{AssetID: stave.AssetID(group), ControlID: stave.ControlID(control)}
}

const (
	private  = "SSH is open to a private address range"
	public   = "SSH is open to public addresses"
	everyone = "SSH is open to the whole internet"

	prodVPC     = "VPC prod (vpc-prod), the group's own"
	devVPC      = "VPC dev (vpc-dev), through peering pcx-dev"
	nonameVPC   = "VPC vpc-noname, through peering pcx-noname"
	partner1VPC = "VPC vpc-partner1, through peering pcx-partner1, may be able to connect"
	partner2VPC = "VPC vpc-partner2, through peering pcx-partner2, may be able to connect"
)

// Each fix on data, in all three partitions: before, after the fix, after Undo.
// All groups are in one snapshot, because Stave takes seconds for each run.
func TestFix(t *testing.T) {
	https, bastion := tcp(443, 443, "10.10.0.0/16"), tcp(22, 22, "sg-bastion")
	rows := []struct {
		name         string
		remove, stay []rule // the rules that the fix removes, and the group's others
		problem, why string
		affects      []string
		wide         []string // what the checks on other ports say, one for each wide rule
		notes        []string // the notes that not every fix has
		details      []string
		after        []string // what Stave says after the fix, nil for nothing
	}{
		{"another VPC, as in the lab", []rule{tcp(22, 22, "10.10.0.0/16")}, []rule{https, bastion}, private,
			"Every machine in 10.10.0.0/16 can try to log in by SSH. That includes another VPC: dev.", []string{devVPC}, nil, nil,
			[]string{"A rule lets in 10.10.0.0/16 on TCP port 22. It has addresses of VPC dev (vpc-dev) in account 111122223333 and region us-east-1, connected through peering pcx-dev."}, nil},
		{"this VPC, with a description", []rule{{"tcp", 22, 22, "10.20.0.0/16", `it's "all" $(false); [ok]`}}, nil, private,
			"Every machine in 10.20.0.0/16 can try to log in by SSH. They are in the same VPC.", []string{prodVPC}, nil, nil,
			[]string{"It has addresses of the group's own VPC, prod (vpc-prod)."}, nil},
		{"unknown", []rule{tcp(22, 22, "192.168.100.100/32")}, nil, private,
			"Every machine in 192.168.100.100/32 can try to log in by SSH. The snapshot doesn't show whose addresses they are.", nil, nil, nil,
			[]string{"The snapshot doesn't show whose addresses they are."}, nil},
		{"partly this VPC", []rule{tcp(22, 22, "10.20.0.0/15")}, nil, private,
			"Every machine in 10.20.0.0/15 can try to log in by SSH. For some, the snapshot doesn't show whose they are.", []string{prodVPC}, nil, nil,
			[]string{"For any other address in it, the snapshot doesn't show whose it is."}, nil},
		{"unsure", []rule{tcp(22, 22, "10.40.0.0/16")}, nil, private,
			"SSH is open to every machine in 10.40.0.0/16. VPC vpc-partner1 may be able to connect.", []string{partner1VPC}, nil, nil,
			[]string{"VPC vpc-partner1 in account 444455556666 and region eu-west-1 may be able to connect: its peering pcx-partner1 is active, but the snapshot doesn't show every route."}, nil},
		{"two unsure", []rule{tcp(22, 22, "10.40.0.0/15")}, nil, private,
			"SSH is open to every machine in 10.40.0.0/15. 2 other VPCs may be able to connect.", []string{partner1VPC, partner2VPC}, nil, nil, nil, nil},
		{"every protocol, everybody inside", []rule{{"-1", 0, 0, "10.0.0.0/8", "all from inside"}}, []rule{bastion}, private,
			"SSH is open to every machine in 10.0.0.0/8. That includes 2 other VPCs.", []string{devVPC, nonameVPC, prodVPC, partner1VPC, partner2VPC},
			[]string{"something in 10.0.0.0/8 uses more than SSH: its rule opens every port and protocol, and"}, nil,
			[]string{"A rule lets in 10.0.0.0/8 on every port and protocol.", "unless another rule opens it too"}, nil},
		{"three rules", []rule{tcp(20, 30, "10.10.1.0/24"), tcp(22, 22, "10.20.0.0/16"), tcp(0, 65535, "10.20.0.0/16")}, []rule{https, tcp(3000, 4000, "10.10.0.0/16")}, "SSH is open to private address ranges",
			"Every machine in 2 private ranges can try to log in by SSH. That includes another VPC: dev.", []string{devVPC, prodVPC},
			[]string{"something in 10.20.0.0/16 uses more than SSH: its rule opens TCP ports 0 to 65535, and", "something in 10.10.1.0/24 uses more than SSH: its rule opens TCP ports 20 to 30, and"}, nil, nil, nil},
		{"everyone", []rule{tcp(22, 22, "0.0.0.0/0")}, nil, everyone,
			"This group lets anyone on the internet try to log in by SSH. 2 other VPCs can try too.", []string{devVPC, nonameVPC, prodVPC, partner1VPC, partner2VPC}, nil,
			[]string{"Removing the rule closes both: its public addresses and its private ones."},
			[]string{"This is the whole internet, which is worse than a private range."}, nil},
		{"public too, nobody known", []rule{tcp(22, 22, "172.0.0.0/8")}, nil, public,
			"This group lets public addresses try to log in by SSH. Private addresses can try too.", nil, nil,
			[]string{"Removing the rule closes both: its public addresses and its private ones."},
			[]string{"This range has public addresses too, which is worse than only private ones."}, nil},
		{"public in one rule, another VPC in the other", []rule{tcp(22, 22, "10.10.0.0/16"), tcp(22, 22, "172.0.0.0/8")}, nil, public,
			"This group lets public addresses try to log in by SSH. Another VPC can try too: dev.", []string{devVPC}, nil,
			[]string{"Removing the rule closes both: its public addresses and its private ones."}, nil, nil},
		{"IPv6 beside it", []rule{tcp(22, 22, "10.10.0.0/16")}, []rule{tcp(22, 22, "::/0"), tcp(20, 30, "2001:db8:1111:2222:3333:4444:5555:6666/128"), tcp(443, 443, "2600::/16")}, private,
			"Every machine in 10.10.0.0/16 can try to log in by SSH. That includes another VPC: dev.", []string{devVPC}, nil,
			[]string{"This fix doesn't close IPv6 range 2001:db8:1111:2222:3333:4444:5555:6666/128.", "This fix doesn't close IPv6 range ::/0, the whole internet."},
			[]string{"open port 22 to IPv6 ranges: 2001:db8:1111:2222:3333:4444:5555:6666/128, ::/0 (the whole internet)."}, nil},
		{"a prefix list beside it", []rule{tcp(22, 22, "10.10.0.0/16")}, []rule{tcp(22, 22, "pl-12345678901234567")}, private,
			"Every machine in 10.10.0.0/16 can try to log in by SSH. That includes another VPC: dev.", []string{devVPC}, nil,
			[]string{"This fix doesn't close prefix list pl-12345678901234567 on port 22."},
			[]string{"Stave can't decide"}, []string{"undecided"}},
	}
	type check struct {
		row int
		g   group
	}
	var checks []check
	var groups, others, fixedGroups []group
	for _, p := range []struct{ partition, region string }{{"aws", "eu-west-1"}, {"aws-us-gov", "us-gov-west-1"}, {"aws-cn", "cn-north-1"}} {
		for i, c := range rows {
			g := group{"sg-" + p.region + strconv.Itoa(i), p.partition, p.region, slices.Concat(c.remove, c.stay)}
			checks, groups = append(checks, check{i, g}), append(groups, g)
			g.rules = c.stay
			fixedGroups = append(fixedGroups, g)
		}
		others = append(others, group{"sg-other" + p.region, p.partition, p.region, []rule{tcp(22, 22, "10.10.0.0/16")}}) // never fixed
	}
	db := snapshot(t, append(groups, others...)...)
	start := captured(t, db)
	before := conclude(t, db)
	fixes := map[string]Fix{}
	for _, c := range checks {
		fixes[c.g.arn()] = remediate(t, db, finding(c.g.arn(), ssh))[0]
	}
	if captured(t, db) != start {
		t.Fatal("Remediate changed the snapshot")
	}
	for _, c := range checks {
		run(t, db, fixes[c.g.arn()].Commands)
	}
	after, fixed := conclude(t, db), captured(t, db)
	if fixed != captured(t, snapshot(t, append(fixedGroups, others...)...)) {
		t.Error("the fixes changed more or less than the rules they are for")
	}
	for _, c := range checks {
		run(t, db, fixes[c.g.arn()].Undo)
	}
	undone := conclude(t, db)
	if captured(t, db) != start {
		t.Error("Undo didn't restore the snapshot exactly")
	}
	for _, o := range others {
		if want := []string{ssh}; !slices.Equal(before[o.arn()], want) || !slices.Equal(after[o.arn()], want) {
			t.Errorf("%s: %v, then %v, want %v", o.arn(), before[o.arn()], after[o.arn()], want)
		}
	}

	for _, c := range checks {
		row, g := rows[c.row], c.g
		t.Run(row.name+", "+g.partition, func(t *testing.T) {
			for _, r := range []struct {
				when      string
				got, want []string
			}{{"before", before[g.arn()], []string{ssh}}, {"after the fix", after[g.arn()], row.after}, {"after Undo", undone[g.arn()], []string{ssh}}} {
				t.Logf("%s: findings %v, want %v", r.when, r.got, r.want)
				if !slices.Equal(r.got, r.want) {
					t.Errorf("%s: findings %v, want %v", r.when, r.got, r.want)
				}
			}
			fix := fixes[g.arn()]
			checkWording(t, fix)
			if fix.Group != g.arn() || fix.Control != ssh || fix.NoFix != "" {
				t.Errorf("got %+v", fix)
			}
			if fix.Problem != row.problem || fix.Why != row.why {
				t.Errorf("\n got %q, %q\nwant %q, %q", fix.Problem, fix.Why, row.problem, row.why)
			}
			if !slices.Equal(fix.Affects, row.affects) {
				t.Errorf("Affects\n got %q\nwant %q", fix.Affects, row.affects)
			}
			// One command for each rule, and nothing else, in transform's order.
			lines := func(commands []string) (out []string) {
				for _, c := range commands {
					out = append(out, strings.Join(args(t, c), " "))
				}
				slices.Sort(out)
				return out
			}
			var commands, undo []string
			for _, r := range row.remove {
				commands, undo = append(commands, strings.Join(revoke(g, r), " ")), append(undo, strings.Join(authorize(g, r), " "))
			}
			slices.Sort(commands)
			slices.Sort(undo)
			if got := lines(fix.Commands); !slices.Equal(got, commands) {
				t.Errorf("Commands\n got %q\nwant %q", got, commands)
			}
			if got := lines(fix.Undo); !slices.Equal(got, undo) {
				t.Errorf("Undo\n got %q\nwant %q", got, undo)
			}
			if len(fix.Before) != 1+len(row.wide) {
				t.Fatalf("Before is %+v, want the check on SSH and %d more", fix.Before, len(row.wide))
			}
			for _, w := range []string{"someone uses SSH from ", "for example through a bastion", "first add a rule with the security group of the bastion as the source"} {
				if !strings.Contains(fix.Before[0].Text, w) {
					t.Errorf("no %q in Before: %s", w, fix.Before[0].Text)
				}
			}
			for _, r := range row.remove {
				if !strings.Contains(fix.Before[0].Text, r.peer) {
					t.Errorf("no %q in Before: %s", r.peer, fix.Before[0].Text)
				}
			}
			for i, w := range row.wide {
				if !strings.Contains(fix.Before[i+1].Text, w) {
					t.Errorf("no %q in Before: %s", w, fix.Before[i+1].Text)
				}
			}
			usual := []string{
				"SSH sessions that are open now can go on: this stops only new ones.",
				"After Undo, the rule has a new ID and none of its tags.",
				"Made from a snapshot taken at 2026-12-28T00:00:00Z.",
				"Take a new one if this group has changed since.",
			}
			if got := slices.DeleteFunc(slices.Clone(fix.Notes), func(n string) bool { return slices.Contains(usual, n) }); !slices.Equal(got, row.notes) || len(fix.Notes) != len(usual)+len(got) {
				t.Errorf("Notes %q\nwant the usual ones and %q", fix.Notes, row.notes)
			}
			for _, w := range row.details {
				if !strings.Contains(fix.Details, w) {
					t.Errorf("no %q in Details: %s", w, fix.Details)
				}
			}
		})
	}
}

// Every kind of Why still fits with long names, IDs and ranges. A name that is
// too long for it gives way to the ID, and is whole in Affects.
func TestLongNames(t *testing.T) {
	const dev, partner = "vpc-0123456789abcdef0", "vpc-0123456789abcdef1"
	for name, want := range map[string]string{strings.Repeat("n", 27): strings.Repeat("n", 27), strings.Repeat("n", 28): dev, strings.Repeat("n", 255): dev} {
		long := strings.NewReplacer("'vpc-dev'", "'"+dev+"'", "'dev'", "'"+name+"'", "'vpc-partner1'", "'"+partner+"'").Replace(network())
		for cidr, w := range map[string]string{"10.10.100.100/32": want, "10.40.100.100/32": partner, "0.0.0.0/0": "", "10.0.0.0/7": "", "192.168.100.100/32": ""} {
			g := group{id: "sg-1", rules: []rule{tcp(22, 22, cidr)}}
			fix := remediate(t, fill(t, empty(t), long, g), finding(g.arn(), ssh))[0]
			checkWording(t, fix)
			if !strings.Contains(fix.Why, w) {
				t.Errorf("%s: Why doesn't name %s: %s", cidr, w, fix.Why)
			}
			if w == want && !strings.Contains(strings.Join(fix.Affects, " "), name+" ("+dev+")") {
				t.Errorf("Affects doesn't have the whole name: %q", fix.Affects)
			}
		}
	}
}

// lab is the group of CloudGoat's vpc_peering_overexposed that has the finding,
// with its two VPCs, as Steampipe returned them on the emulator.
var (
	lab        = group{id: "sg-0000000000000016b", rules: []rule{tcp(443, 443, "10.10.0.0/16"), tcp(22, 22, "10.10.0.0/16")}}
	labNetwork = strings.NewReplacer("vpc-dev", "vpc-00000000000000158", "'dev'", "'dev-vpc-labprobe1'", "pcx-dev", "pcx-0000000000000016d").Replace(network())
)

// The answer for the lab, whole.
func TestText(t *testing.T) {
	fix := remediate(t, fill(t, empty(t), labNetwork, lab), finding(lab.arn(), ssh))[0]
	t.Logf("%s", show(fix))
	checkWording(t, fix)
	want := Fix{
		Group: lab.arn(), Control: ssh,
		Problem: "SSH is open to a private address range",
		Why:     "Every machine in 10.10.0.0/16 can try to log in by SSH. That includes another VPC: dev-vpc-labprobe1.",
		Before: []Step{{"Check whether someone uses SSH from 10.10.0.0/16, for example through a bastion. Go if nobody does. " +
			"If someone does, first add a rule with the security group of the bastion as the source.", ""}},
		Commands: []string{"aws ec2 revoke-security-group-ingress --region us-east-1 --group-id sg-0000000000000016b --protocol tcp --port 22 --cidr 10.10.0.0/16"},
		Undo: []string{"aws ec2 authorize-security-group-ingress --region us-east-1 --group-id sg-0000000000000016b --ip-permissions " +
			`'[{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"10.10.0.0/16"}]}]'`},
		Affects: []string{"VPC dev-vpc-labprobe1 (vpc-00000000000000158), through peering pcx-0000000000000016d"},
		Notes: []string{
			"SSH sessions that are open now can go on: this stops only new ones.",
			"After Undo, the rule has a new ID and none of its tags.",
			"Made from a snapshot taken at 2026-12-28T00:00:00Z.",
			"Take a new one if this group has changed since.",
		},
		Details: fix.Details,
	}
	if !reflect.DeepEqual(fix, want) {
		t.Errorf("got\n%s\nwant\n%s", show(fix), show(want))
	}
	for _, w := range []string{"in the same region", "network ACL", "only public IPv4 addresses", "`aws ec2 describe-security-groups --region us-east-1 --group-ids sg-0000000000000016b`"} {
		if !strings.Contains(fix.Details, w) {
			t.Errorf("no %q in Details: %s", w, fix.Details)
		}
	}
}

func TestNoFix(t *testing.T) {
	const mismatch = "Take a new snapshot: this one doesn't show this problem"
	bad := group{id: "sg-bad", rules: []rule{tcp(22, 22, "10.10.0.0/16")}}
	for _, c := range []struct {
		name, control string
		g             group
		text          string
		details       []string
	}{
		{"no rule", ssh, group{id: "sg-1"}, mismatch, []string{"security-group/sg-1", "not made from this snapshot"}},
		{"a security group as the source", ssh, group{id: "sg-1", rules: []rule{tcp(22, 22, "sg-9")}}, mismatch, []string{"security-group/sg-1"}},
		{"only IPv6", ssh, group{id: "sg-1", rules: []rule{tcp(22, 22, "::/0")}}, mismatch, []string{"security-group/sg-1"}},
		{"only a prefix list", ssh, group{id: "sg-1", rules: []rule{tcp(22, 22, "pl-1")}}, mismatch, []string{"security-group/sg-1"}},
		{"not in the snapshot", ssh, group{id: "sg-gone"}, "Take a new snapshot: this group is not in this one", []string{"security-group/sg-gone", "not in the snapshot"}},
		{"unknown control", "CTL.X", bad, "Fix this one by hand: there is no ready fix for it", []string{"CTL.X"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			groups := []group{{id: "sg-beside", rules: bad.rules}}
			if c.g.id != "sg-gone" {
				groups = append(groups, c.g)
			}
			fix := remediate(t, snapshot(t, groups...), finding(c.g.arn(), c.control))[0]
			if want := (Fix{Group: c.g.arn(), Control: c.control, NoFix: c.text, Details: fix.Details}); !reflect.DeepEqual(fix, want) {
				t.Fatalf("got %+v\nwant %+v", fix, want)
			}
			t.Logf("%s\n%s", fix.NoFix, fix.Details)
			checkWording(t, fix)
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
	g := group{id: "sg-1", rules: []rule{tcp(22, 22, "nonsense")}}
	if _, err := Remediate(t.Context(), snapshot(t, g), []stave.Finding{finding(g.arn(), ssh)}); err == nil || !strings.Contains(err.Error(), "E_RULE_UNREADABLE") {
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
	a, b := group{id: "sg-a", rules: []rule{tcp(22, 22, "10.10.0.0/16")}}, group{id: "sg-b", rules: []rule{tcp(22, 22, "10.20.0.0/16"), tcp(22, 22, "10.40.0.0/16")}}
	fill(t, db, network(), a, b)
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
	findings := []stave.Finding{finding(b.arn(), ssh), finding("gone", ssh), finding(a.arn(), "CTL.X"), finding(a.arn(), ssh)}
	commands := []int{2, 0, 0, 1}
	fixes := remediate(t, db, findings...)
	for i, f := range findings {
		fix := fixes[i]
		if fix.Group != string(f.AssetID) || fix.Control != string(f.ControlID) || fix.Details == "" || (fix.NoFix == "") != (commands[i] > 0) || len(fix.Commands) != commands[i] {
			t.Errorf("%d: got %+v", i, fix)
		}
		if alone := remediate(t, db, f)[0]; !reflect.DeepEqual(alone, fix) {
			t.Errorf("%d: asked alone\n got %+v\nwant %+v", i, alone, fix)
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
