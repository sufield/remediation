package iam

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sufield/stave/pkg/stave"
	tiam "github.com/sufield/transform/iam"
)

// leftover lists the TEMP objects on each of n connections, held at once so
// that they are n different ones.
func leftover(t *testing.T, db *sql.DB, n int) []string {
	t.Helper()
	var out []string
	for range n {
		c, err := db.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		var names sql.NullString
		if err := c.QueryRowContext(context.Background(), `SELECT group_concat(name) FROM temp.sqlite_schema`).Scan(&names); err != nil {
			t.Fatal(err)
		}
		if names.String != "" {
			out = append(out, names.String)
		}
	}
	return out
}

// A snapshot opened read-only gives the same fixes, and neither way of
// opening it changes a byte of it.
func TestSnapshotUnchanged(t *testing.T) {
	src := filepath.Join("testdata", "privesc4-CreateAccessKey.db")
	before, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(remedy(t, open(t, src), finding(user, control)))
	for _, options := range []string{"", "?mode=ro", "?mode=ro&immutable=1"} {
		file := filepath.Join(t.TempDir(), "snapshot.db")
		if err := os.WriteFile(file, before, 0o600); err != nil {
			t.Fatal(err)
		}
		if options != "" {
			if err := os.Chmod(file, 0o400); err != nil {
				t.Fatal(err)
			}
		}
		db, err := sql.Open("sqlite", "file:"+file+options)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := json.Marshal(remedy(t, db, finding(user, control)))
		if !bytes.Equal(got, want) || !bytes.Contains(got, []byte(`detach-user-policy`)) {
			t.Errorf("%q\n got %s\nwant %s", options, got, want)
		}
		db.Close()
		after, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Errorf("%q: the snapshot's bytes changed", options)
		}
		if files, _ := os.ReadDir(filepath.Dir(file)); len(files) != 1 {
			t.Errorf("%q: files left beside the snapshot: %v", options, files)
		}
	}
}

// 20 calls at once on one *sql.DB: each gets its own finding's answer, and no
// connection keeps a TEMP table.
func TestAtOnce(t *testing.T) {
	db := open(t, filepath.Join("testdata", "privesc4-CreateAccessKey.db"))
	db.SetMaxOpenConns(0)
	db.SetMaxIdleConns(20) // keep every connection, to look at afterwards

	asks, _ := evident(t, db)
	asks = asks[:20]
	want := make([]Fix, len(asks))
	for i, f := range asks {
		want[i] = remedy(t, db, f)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, f := range asks {
		wg.Go(func() {
			<-start
			got, err := Remediate(context.Background(), db, []stave.Finding{f})
			if err != nil || !reflect.DeepEqual(got, want[i:i+1]) {
				t.Errorf("call %d\n got %+v, %v\nwant %+v", i, got, err, want[i])
			}
		})
	}
	close(start)
	wg.Wait()
	conns := db.Stats().OpenConnections
	if left := leftover(t, db, conns); len(left) > 0 {
		t.Errorf("TEMP objects left: %q", left)
	}
	t.Logf("20 calls on %d connections, no TEMP object left", conns)
}

// An error or a cancelled call leaves nothing on the connection.
func TestNothingLeftAfterError(t *testing.T) {
	broken := snapshot(t, setPolicy("{not JSON"))
	if _, _, err := withGrants(context.Background(), broken, byHand()["twice"]); err == nil {
		t.Error("a policy that is not JSON: want an error")
	}
	if left := leftover(t, broken, 1); len(left) > 0 {
		t.Errorf("after an error: %q", left)
	}

	db := snapshot(t)
	for i := range 40 { // cancel at 40 different moments of the call
		after := time.Duration(i) * 250 * time.Microsecond
		ctx, cancel := context.WithTimeout(context.Background(), after)
		withGrants(ctx, db, byHand()["twice"])
		cancel()
		if left := leftover(t, db, 1); len(left) > 0 {
			t.Fatalf("after cancelling at %v: %q", after, left)
		}
	}
	if a := ask(t, db, byHand()["twice"]); a.Fix == nil {
		t.Errorf("the connection no longer works: %+v", a)
	}
}

// IAM and transform read [ ] as plain characters, so a pattern with one covers
// no action: the named action is taken out and the pattern stays.
func TestBracketStays(t *testing.T) {
	for _, pattern := range []string{"iam:Create[A]*", "s3:Get[x", "s3:Get]"} {
		db := snapshot(t, setPolicy(statements(`[{"Effect":"Allow","Action":["iam:CreateAccessKey","`+pattern+`"],"Resource":"*"}]`)))
		if fix := fixed(t, db, user, control); len(fix.Commands) != 1 || !hasCommand(fix, `"Action":["`+pattern+`"]`) {
			t.Errorf("%s: want one edit that keeps it: %q", pattern, fix.Commands)
		}
	}
}

// Two grants for the same role deny it once, and name it once.
func TestSameRoleTwice(t *testing.T) {
	g := byHand()["trust, two roles"][0]
	g.Targets = g.Targets[:1]
	again := g
	again.Policy = "trust:" + labRole
	a := ask(t, snapshot(t), []tiam.ControlGrant{g, again})
	if a.Fix == nil || !strings.HasSuffix(strings.Split(a.Fix.Details, "\n\n")[0], "denies it sts:AssumeRole on role privesc4-CreateAccessKey-role"+stopsIt+"."+otherWays) {
		t.Errorf("got %+v", a)
	}
}
