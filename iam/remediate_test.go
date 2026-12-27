package iam

import (
	"database/sql"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

func finding(asset, control string) stave.Finding {
	return stave.Finding{AssetID: stave.AssetID(asset), ControlID: stave.ControlID(control)}
}

// One call, on a read-only snapshot: fixes and NoFixes, each in its finding's
// place, and each what the finding gets when asked alone.
func TestRemediate(t *testing.T) {
	file, err := filepath.Abs(filepath.Join("testdata", "privesc4-CreateAccessKey.db"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+file+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	role := account + "role/privesc4-CreateAccessKey-role"
	asks := []struct {
		asset, control string
		noFix, details string
	}{
		{user, "CTL.X", "Fix this one by hand: there is no ready fix for it", "this library has no fix for CTL.X"},
		{role, control, "", ""},
		{user, "CTL.IAM.ESCALATE.ADDUSERTOGROUP.001", "Take a new snapshot: this one doesn't explain the finding", "nothing in this snapshot says what opened the path"},
		{user, control, "", ""},
		{"someone", control, "Take a new snapshot: this one doesn't explain the finding", "nothing in this snapshot says what opened the path"},
		{role, control, "", ""},
	}
	var findings []stave.Finding
	for _, a := range asks {
		findings = append(findings, finding(a.asset, a.control))
	}
	fixes, err := Remediate(t.Context(), db, findings)
	if err != nil || len(fixes) != len(asks) {
		t.Fatalf("got %d fixes for %d findings, %v", len(fixes), len(asks), err)
	}
	for i, a := range asks {
		fix := fixes[i]
		if fix.Principal != a.asset || fix.Control != a.control {
			t.Errorf("fix %d is for %s %s, want %s %s", i, fix.Principal, fix.Control, a.asset, a.control)
		}
		if a.noFix == "" && (fix.NoFix != "" || len(fix.Commands) == 0) {
			t.Errorf("%d: want commands, got %+v", i, fix)
		}
		if want := (Fix{Principal: a.asset, Control: a.control, NoFix: a.noFix, Details: a.details}); a.noFix != "" && !reflect.DeepEqual(fix, want) {
			t.Errorf("%d\n got %+v\nwant %+v", i, fix, want)
		}
		if alone, err := Remediate(t.Context(), db, findings[i:i+1]); err != nil || len(alone) != 1 || !reflect.DeepEqual(alone[0], fix) {
			t.Errorf("%d: asked alone\n got %+v, %v\nwant %+v", i, alone, err, fix)
		}
	}
	if fixes, err := Remediate(t.Context(), db, nil); err != nil || len(fixes) != 0 {
		t.Errorf("no findings: got %+v, %v", fixes, err)
	}
}
