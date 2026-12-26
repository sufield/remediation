package iam

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"
	tiam "github.com/sufield/transform/iam"
	_ "modernc.org/sqlite"
)

const account = "arn:aws:iam::000000000000:"

// labs is apps/iam's 31 labs: database, principal and the expected control.
var labs = []struct{ name, principal, control string }{
	{"privesc1-CreateNewPolicyVersion", "user/privesc1-CreateNewPolicyVersion-user", "CREATEPOLICYVERSION.001"},
	{"privesc2-SetExistingDefaultPolicyVersion", "user/privesc2-SetExistingDefaultPolicyVersion-user", "CREATEPOLICYVERSION.001"},
	{"privesc3-CreateEC2WithExistingIP", "user/privesc3-CreateEC2WithExistingInstanceProfile-user", "PASSROLE.RUNINSTANCES.001"},
	{"privesc4-CreateAccessKey", "user/privesc4-CreateAccessKey-user", "CREATEACCESSKEY.001"},
	{"privesc5-CreateLoginProfile", "user/privesc5-CreateLoginProfile-user", "CREATELOGINPROFILE.001"},
	{"privesc6-UpdateLoginProfile", "user/privesc6-UpdateLoginProfile-user", "UPDATELOGINPROFILE.001"},
	{"privesc7-AttachUserPolicy", "user/privesc7-AttachUserPolicy-user", "ATTACHUSERPOLICY.001"},
	{"privesc8-AttachGroupPolicy", "user/privesc8-AttachGroupPolicy-user", "ATTACHGROUPPOLICY.001"},
	{"privesc9-AttachRolePolicy", "user/privesc9-AttachRolePolicy-user", "ATTACHROLEPOLICY.001"},
	{"privesc10-PutUserPolicy", "user/privesc10-PutUserPolicy-user", "PUTUSERPOLICY.001"},
	{"privesc11-PutGroupPolicy", "user/privesc11-PutGroupPolicy-user", "PUTGROUPPOLICY.001"},
	{"privesc12-PutRolePolicy", "user/privesc12-PutRolePolicy-user", "PUTROLEPOLICY.001"},
	{"privesc13-AddUserToGroup", "user/privesc13-AddUserToGroup-user", "ADDUSERTOGROUP.001"},
	{"privesc14-UpdatingAssumeRolePolicy", "user/privesc14-UpdatingAssumeRolePolicy-user", "UPDATETRUST.001"},
	{"privesc15-PassExistingRoleToNewLambdaThenInvoke", "user/privesc15-PassExistingRoleToNewLambdaThenInvoke-user", "PASSROLE.CREATEFUNCTION.001"},
	{"privesc16-PassRoleToNewLambdaThenTriggerWithNewDynamo", "user/privesc16-PassRoleToNewLambdaThenTriggerWithNewDynamo-user", "PASSROLE.CREATEFUNCTION.001"},
	{"privesc17-EditExistingLambdaFunctionWithRole", "user/privesc17-EditExistingLambdaFunctionWithRole-user", "EDITLAMBDA.001"},
	{"privesc18-PassExistingRoleToNewGlueDevEndpoint", "user/privesc18-PassExistingRoleToNewGlueDevEndpoint-user", "PASSROLE.CREATEDEVENDPOINT.001"},
	{"privesc19-UpdateExistingGlueDevEndpoint", "user/privesc19-UpdateExistingGlueDevEndpoint-user", "UPDATEDEVENDPOINT.001"},
	{"privesc20-PassExistingRoleToCloudFormation", "user/privesc20-PassExistingRoleToCloudFormation-user", "PASSROLE.CREATESTACK.001"},
	{"privesc21-PassExistingRoleToNewDataPipeline", "user/privesc21-PassExistingRoleToNewDataPipeline-user", "PASSROLE.CREATEPIPELINE.001"},
	{"privesc-codeBuildCreateProjectPassRole", "user/privesc-codeBuildCreateProjectPassRole-user", "STARTBUILD.001"},
	{"privesc-sageMakerCreateNotebookPassRole", "user/privesc-sageMakerCreateNotebookPassRole-user", "PASSROLE.CREATENOTEBOOK.001"},
	{"privesc-sageMakerCreateProcessingJob", "user/privesc-sageMakerCreateProcessingJobPassRole-user", "PASSROLE.CREATEPROCESSINGJOB.001"},
	{"privesc-sageMakerCreateTrainingJob", "user/privesc-sageMakerCreateTrainingJobPassRole-user", "PASSROLE.CREATETRAININGJOB.001"},
	{"privesc-sageMakerCreatePresignedNotebookURL", "user/privesc-sageMakerCreatePresignedNotebookURL-user", "SAGEMAKER.PRESIGNEDURL.001"},
	{"privesc-cloudFormationUpdateStack", "user/privesc-CloudFormationUpdateStack-user", "CONFUSED.CFN.UPDATE.001"},
	{"privesc-ec2InstanceConnect", "user/privesc-ec2InstanceConnect-user", "SENDSSHPUBLICKEY.001"},
	{"privesc-ssmSendCommand", "user/privesc-ssmSendCommand-user", "PASSROLE.SENDCOMMAND.001"},
	{"privesc-ssmStartSession", "user/privesc-ssmStartSession-user", "STARTSESSION.001"},
	{"privesc-AssumeRole", "role/privesc-AssumeRole-starting-role", "ASSUMEROLE.001"},
}

// open copies a database into a temporary folder and opens the copy.
func open(t *testing.T, src string) *sql.DB {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), filepath.Base(src))
	if err := os.WriteFile(dst, b, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", dst)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return db
}

// findings runs transform and Stave on db: every finding as "asset control",
// and transform's grants.
func findings(t *testing.T, db *sql.DB) (map[string]bool, []tiam.ControlGrant) {
	t.Helper()
	ctx := context.Background()
	snap, err := tiam.Transform(ctx, db, tiam.Options{CollectedBy: account + "user/emulator"})
	if err != nil {
		t.Fatal(err)
	}
	r, err := snap.Reader()
	if err != nil {
		t.Fatal(err)
	}
	obs, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	a, err := stave.Apply(ctx, stave.Config{Snapshot: bytes.NewReader(obs), ControlIDPrefix: "CTL.IAM.ESCALATE.", SkipChains: true})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, f := range a.Findings {
		out[string(f.AssetID)+" "+string(f.ControlID)] = true
	}
	grants, err := snap.Grants()
	if err != nil {
		t.Fatal(err)
	}
	return out, grants
}

// fixed asserts the finding is present, remediates it, applies the commands
// and asserts it is gone with no new finding; then applies Undo and asserts
// the finding is back.
func fixed(t *testing.T, db *sql.DB, principal, control string) Fix {
	t.Helper()
	key := principal + " " + control
	before, grants := findings(t, db)
	if !before[key] {
		t.Fatalf("no finding %s before the fix", key)
	}
	var mine []tiam.ControlGrant
	for _, g := range grants {
		if g.AssetID == principal && g.Control == control {
			mine = append(mine, g)
		}
	}
	fix, err := Remediate(context.Background(), db, mine)
	if err != nil {
		t.Fatalf("Remediate: %v", err)
	}
	if len(fix.Commands) == 0 || len(fix.Undo) == 0 || fix.Summary == "" {
		t.Fatalf("incomplete fix: %+v", fix)
	}
	checkWording(t, fix)
	run(t, db, fix.Commands)
	after, _ := findings(t, db)
	if after[key] {
		t.Errorf("%s still open after:\n%s", key, strings.Join(fix.Commands, "\n"))
	}
	for k := range after {
		if !before[k] {
			t.Errorf("new finding %s after:\n%s", k, strings.Join(fix.Commands, "\n"))
		}
	}
	run(t, db, fix.Undo)
	if again, _ := findings(t, db); !again[key] {
		t.Errorf("%s not back after Undo:\n%s", key, strings.Join(fix.Undo, "\n"))
	}
	if path := os.Getenv("REMEDIATION_DUMP"); path != "" {
		dump(t, path, fix)
	}
	return fix
}

// dump appends the fix as one JSON line, for checking with the AWS CLI.
func dump(t *testing.T, path string, fix Fix) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := json.NewEncoder(f).Encode(fix); err != nil {
		t.Fatal(err)
	}
}

// checkWording holds for every fix: a plain summary, "1 other" not
// "1 others", and a stale-snapshot warning for each replaced document.
func checkWording(t *testing.T, fix Fix) {
	t.Helper()
	if strings.Contains(fix.Summary, "arn:") || strings.Contains(fix.Summary, "CTL.") {
		t.Errorf("summary names an ARN or control: %s", fix.Summary)
	}
	for _, w := range append([]string{fix.Summary}, fix.Warnings...) {
		if strings.Contains(w, " 1 others") {
			t.Errorf("wrong plural: %s", w)
		}
	}
	for _, c := range fix.Commands {
		replaces := strings.Contains(c, "create-policy-version") ||
			(strings.Contains(c, "-policy --") && strings.HasPrefix(strings.Fields(c)[2], "put-") && !strings.Contains(c, "--policy-name remediation-"))
		if replaces && !slices.ContainsFunc(fix.Warnings, func(w string) bool { return strings.Contains(w, "take a new snapshot") }) {
			t.Errorf("no stale-snapshot warning for %s", c)
		}
	}
}

// labFix fixes one lab by name.
func labFix(t *testing.T, name string) Fix {
	t.Helper()
	for _, l := range labs {
		if l.name == name {
			return fixed(t, open(t, filepath.Join("testdata", l.name+".db")), account+l.principal, "CTL.IAM.ESCALATE."+l.control)
		}
	}
	t.Fatalf("no lab %s", name)
	return Fix{}
}

func TestLabs(t *testing.T) {
	for _, l := range labs {
		t.Run(l.name, func(t *testing.T) {
			db := open(t, filepath.Join("testdata", l.name+".db"))
			fixed(t, db, account+l.principal, "CTL.IAM.ESCALATE."+l.control)
		})
	}
}
