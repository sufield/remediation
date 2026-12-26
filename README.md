# remediation

Fixing an IAM escalation finding usually means searching old tickets, or asking
whoever fixed the last one. This library gives you the exact AWS CLI commands
for one finding, the commands that undo them, who else the change affects, and
what to check first. Any engineer who can change IAM can fix the finding on
their own. You only need to involve others when Affects lists someone, or a
warning needs a decision.

You give it the snapshot database and `transform`'s evidence for one finding: a
principal and a Stave control. It returns a `Fix`: a plain summary, the
commands to run in order, the undo commands, the other users, roles and groups
the change touches, and the warnings.

```
go get github.com/sufield/remediation
```

It reads the same snapshot as [transform](https://github.com/sufield/transform),
which decides which escalation paths are open. The findings come from
[Stave](https://github.com/sufield/stave).

**Read every command before you run it.** The library never calls AWS and never
runs anything. You run the commands yourself, with your own profile and region.

## How it chooses

A path needs all of its actions, so blocking one action closes the path. It
blocks `iam:PassRole` if the path uses it, otherwise the path's first action. It
blocks that action in every policy that grants it:

- A customer-managed policy that names the action: a new default version without
  it. If the action was all the policy allowed, the policy is detached instead.
- An inline policy that names the action: the policy is rewritten without it,
  or deleted if nothing is left.
- A wildcard that matches the action, a `NotAction`, an AWS-managed policy or a
  role's trust policy: a new inline policy on the principal that denies only
  that action. For a trust policy, the deny covers only the roles it opened. A
  trust policy is never edited.

## Use

```go
snap, err := tiam.Transform(ctx, db, tiam.Options{}) // github.com/sufield/transform/iam
if err != nil {
	return err
}
grants, err := snap.Grants()
if err != nil {
	return err
}
var mine []tiam.ControlGrant // one finding: a principal and a control
for _, g := range grants {
	if g.AssetID == principal && g.Control == control {
		mine = append(mine, g)
	}
}
fix, err := iam.Remediate(ctx, db, mine) // errors.Is(err, iam.ErrNoFix): no safe command, the message says why
```

## A real fix

The privesc3 lab:

```
Summary:  User privesc3-CreateEC2WithExistingInstanceProfile-user could start an EC2
          instance that runs as a stronger role. This removes iam:PassRole from policy
          privesc3-CreateEC2WithExistingInstanceProfile, as a new default version.
Commands: aws iam create-policy-version --policy-arn arn:aws:iam::000000000000:policy/privesc3-CreateEC2WithExistingInstanceProfile --policy-document '{"Statement":[{"Action":["ec2:DescribeInstances","ec2:RunInstances","ec2:CreateKeyPair","ec2:AssociateIamInstanceProfile"],"Effect":"Allow","Resource":"*"}],"Version":"2012-10-17"}' --set-as-default
Undo:     aws iam set-default-policy-version --policy-arn arn:aws:iam::000000000000:policy/privesc3-CreateEC2WithExistingInstanceProfile --version-id v1
Affects:  arn:aws:iam::000000000000:role/privesc3-CreateEC2WithExistingInstanceProfile-role
Warnings: If ...-user really needs to pass a role, limit the Resource of its iam:PassRole
          to that role instead of blocking iam:PassRole.
          This fix was made from version v1 of policy ...privesc3-CreateEC2WithExistingInstanceProfile,
          as captured at 2026-12-26T02:27:24Z. Check the current default version with
          `aws iam get-policy --policy-arn ...`: if it has changed since then, take a new
          snapshot instead of running this fix.
          This also changes access for 1 other in Affects: check that each still has
          what it needs.
```

## What it doesn't do

- It doesn't decide whether a path is open. `transform` and Stave do that.
- It doesn't say the account is safe. A fix closes one path from one principal.
  In the AssumeRole lab, for example, the intermediate role keeps its own finding.
- It doesn't prove the fix worked. Take a new snapshot after running the
  commands and check that the finding is gone.
- It doesn't call AWS, run commands or write files.
- It covers IAM only.

Undo can't bring back a policy version the fix deleted to make room: a managed
policy keeps at most 5. The fix warns you when it does this.

## Licence

Apache 2.0: see [LICENSE](LICENSE). The test databases in `iam/testdata` come
from Bishop Fox's [iam-vulnerable](https://github.com/BishopFox/iam-vulnerable)
labs, MIT licensed: see [iam/testdata/LICENSE](iam/testdata/LICENSE).
