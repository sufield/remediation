package iam

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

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

// stronger is what the labs leave out: a role that every service of a PassRole path
// can use, and a group, both with full access. Without one that gives more
// access than the principal has, transform says those paths are closed.
const stronger = `
INSERT INTO iam_role (arn, name, attached_policy_arns, assume_role_policy) VALUES ('arn:aws:iam::000000000000:role/stronger', 'stronger', '["arn:aws:iam::aws:policy/AdministratorAccess"]',
 '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":["ec2.amazonaws.com","lambda.amazonaws.com","glue.amazonaws.com","cloudformation.amazonaws.com","datapipeline.amazonaws.com","codebuild.amazonaws.com","sagemaker.amazonaws.com"]}}]}');
INSERT INTO iam_group (arn, name, attached_policy_arns) VALUES ('arn:aws:iam::000000000000:group/stronger', 'stronger', '["arn:aws:iam::aws:policy/AdministratorAccess"]')`

// open copies a database into a temporary folder, adds stronger and opens the copy.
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
	if _, err := db.Exec(stronger); err != nil {
		t.Fatal(err)
	}
	return db
}

// lab opens one of the labs. In privesc9 and privesc12 the user may change a role
// that only the administrator can assume, so here that role trusts the user instead.
func lab(t *testing.T, name string) *sql.DB {
	t.Helper()
	db := open(t, filepath.Join("testdata", name+".db"))
	if name == "privesc9-AttachRolePolicy" || name == "privesc12-PutRolePolicy" {
		if err := one(db.Exec(`UPDATE iam_role SET assume_role_policy = replace(assume_role_policy, 'user/emulator', ?) WHERE name = ?`, "user/"+name+"-user", name+"-role")); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// findings runs transform and Stave on db: every finding, by "asset control".
func findings(t *testing.T, db *sql.DB) map[string]stave.Finding {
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
	out := map[string]stave.Finding{}
	for _, f := range a.Findings {
		out[string(f.AssetID)+" "+string(f.ControlID)] = f
	}
	return out
}

// remedy is Remediate for one finding.
func remedy(t *testing.T, db *sql.DB, f stave.Finding) Fix {
	t.Helper()
	fixes, err := Remediate(t.Context(), db, []stave.Finding{f})
	if err != nil {
		t.Fatal(err)
	}
	return fixes[0]
}

// fixed asserts the finding is present, remediates it, applies the commands
// and asserts it is gone with no new finding; then applies Undo and asserts
// the finding is back.
func fixed(t *testing.T, db *sql.DB, principal, control string) Fix {
	t.Helper()
	key := principal + " " + control
	before := findings(t, db)
	f, ok := before[key]
	if !ok {
		t.Fatalf("no finding %s before the fix", key)
	}
	fix := remedy(t, db, f)
	if len(fix.Commands) == 0 || len(fix.Undo) == 0 || fix.Details == "" {
		t.Fatalf("incomplete fix: %+v", fix)
	}
	checkWording(t, fix)
	run(t, db, fix.Commands)
	after := findings(t, db)
	if _, ok := after[key]; ok {
		t.Errorf("%s still open after:\n%s", key, strings.Join(fix.Commands, "\n"))
	}
	for k := range after {
		if _, ok := before[k]; !ok {
			t.Errorf("new finding %s after:\n%s", k, strings.Join(fix.Commands, "\n"))
		}
	}
	run(t, db, fix.Undo)
	if _, ok := findings(t, db)[key]; !ok {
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

// short checks one short field: not empty, within its limit (0 for none), no
// ARN, control ID or policy JSON.
func short(t *testing.T, field, text string, limit int) {
	t.Helper()
	if n := utf8.RuneCountInString(text); n == 0 || limit > 0 && n > limit {
		t.Errorf("%s has %d characters, want 1 to %d: %q", field, n, limit, text)
	}
	if strings.Contains(text, "arn:") || strings.Contains(text, "CTL.") || strings.Contains(text, `{"`) || strings.Contains(text, "%") {
		t.Errorf("%s has an ARN, a control ID, JSON or a stray %%: %q", field, text)
	}
}

// checkWording holds for every fix: short fields, a summary with no ARN,
// "1 other" not "1 others", and a stale-snapshot check for each replaced document.
func checkWording(t *testing.T, fix Fix) {
	t.Helper()
	short(t, "Problem", fix.Problem, 60)
	short(t, "Why", fix.Why, 120)
	for _, s := range fix.Before {
		short(t, "Before", s.Text, 0)
		if !strings.Contains(s.Text, "Go if") {
			t.Errorf("Before does not say what means go: %q", s.Text)
		}
		if s.Command != "" {
			if w, err := words(s.Command); err != nil || w[0] != "aws" {
				t.Errorf("not one aws command: %s: %v", s.Command, err)
			}
		}
	}
	for _, n := range fix.Notes {
		short(t, "Notes", n, 80)
	}
	short(t, "the summary", strings.Split(fix.Details, "\n\n")[0], 0)
	if strings.Contains(fix.Details, " 1 others") {
		t.Errorf("wrong plural: %s", fix.Details)
	}
	for _, c := range fix.Commands {
		replaces := strings.Contains(c, "create-policy-version") ||
			(strings.Contains(c, "-policy --") && strings.HasPrefix(strings.Fields(c)[2], "put-") && !strings.Contains(c, "--policy-name remediation-"))
		if replaces && (!strings.Contains(fix.Details, "take a new snapshot") || !hasStep(fix, "take a new snapshot", "aws iam ")) {
			t.Errorf("no stale-snapshot check for %s", c)
		}
	}
}

// labFix fixes one lab by name.
func labFix(t *testing.T, name string) Fix {
	t.Helper()
	for _, l := range labs {
		if l.name == name {
			return fixed(t, lab(t, l.name), account+l.principal, "CTL.IAM.ESCALATE."+l.control)
		}
	}
	t.Fatalf("no lab %s", name)
	return Fix{}
}

func TestLabs(t *testing.T) {
	for _, l := range labs {
		t.Run(l.name, func(t *testing.T) {
			t.Parallel()
			fixed(t, lab(t, l.name), account+l.principal, "CTL.IAM.ESCALATE."+l.control)
		})
	}
}
