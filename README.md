# remediation

Fixing an IAM escalation finding usually means searching old tickets, or asking
whoever fixed the last one. This library gives you the exact AWS CLI commands
for each finding, the commands that undo them, who else the change affects, and
what to check first. Any engineer who can change IAM can fix the finding on
their own. You only need to involve others when Affects lists someone, or a
check in Before needs a decision.

You give it the snapshot database and Stave's findings. It returns one `Fix` for
each finding, in the same order: the problem and why it matters in plain words,
what to check before running, the commands to run in order, the undo commands,
the other users, roles and groups the change touches, notes, and `Details` with
the full explanation.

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
  that action, on every resource. A trust policy is never edited.
- `sts:AssumeRole`, however it is granted: always a deny, on only the roles the
  finding is about. No policy that allows it is edited, so the principal can
  still assume any other role it could before.

## How it is built

Three jobs, each in its own part of `iam`:

- `transform` says which statement opened the path, and how. The library only
  checks that this evidence fits the snapshot. If it doesn't, that finding gets a
  `NoFix`.
- `choose.sql` picks the change to make: edit, detach or deny. It writes that
  down as facts and names in the few tables of `plan.sql`.
- `write.sql` turns those tables into commands, checks and words, with the text
  in `catalog.sql`. It never sees the snapshot.

The rule: `transform` interprets policies, `remediation` doesn't. It opens a
policy only to take a named action out of it.

## Use

```go
fixes, err := iam.Remediate(ctx, db, assessment.Findings) // from stave.Apply
if err != nil {
	return err // something is broken
}
for _, fix := range fixes {
	if fix.NoFix != "" {
		fmt.Println(fix.Principal, fix.NoFix) // no safe command: what to do instead
		continue
	}
	fmt.Println(fix.Commands)
}
```

It reads only `AssetID` and `ControlID` of a finding, and gets `transform`'s
evidence from the snapshot itself. For EC2 findings, call `ec2.Remediate` with
the EC2 snapshot in the same way.

## A real fix

The privesc3 lab:

```
Problem:  This user can start a server with a stronger role
Why:      It can start an EC2 instance with a stronger role. Its software then gets that
          role's access.
Before:   1. Check whether this user needs to pass a role to an AWS service. Go if it
          doesn't. If it does, limit which role it can pass instead of running this fix.
          2. Check the default version of policy privesc3-CreateEC2WithExistingInstanceProfile.
          Go if it is still v1. If not, take a new snapshot instead of running this fix.
          aws iam get-policy --policy-arn arn:aws:iam::000000000000:policy/privesc3-CreateEC2WithExistingInstanceProfile
          3. Check the other one in Affects: it may lose the same access. Go if it doesn't
          need it. If it does, give it that access another way first.
Commands: aws iam create-policy-version --policy-arn arn:aws:iam::000000000000:policy/privesc3-CreateEC2WithExistingInstanceProfile --policy-document '{"Statement":[{"Action":["ec2:DescribeInstances","ec2:RunInstances","ec2:CreateKeyPair","ec2:AssociateIamInstanceProfile"],"Effect":"Allow","Resource":"*"}],"Version":"2012-10-17"}' --set-as-default
Undo:     aws iam set-default-policy-version --policy-arn arn:aws:iam::000000000000:policy/privesc3-CreateEC2WithExistingInstanceProfile --version-id v1
Affects:  arn:aws:iam::000000000000:role/privesc3-CreateEC2WithExistingInstanceProfile-role
Notes:    Made from a snapshot taken at 2026-12-26T02:27:24Z.
          Take a new one if this user's access has changed since.
Details:  User privesc3-CreateEC2WithExistingInstanceProfile-user could start an EC2 ...
```

With no safe command, `NoFix` says what to do instead in one short sentence, such
as "Fix this one by hand: there is no ready fix for it", and `Details` has the
full reason. Only `Principal` and `Control` are filled in beside them. A control
this library doesn't know gets a `NoFix` too.

An error means something is broken, such as a snapshot that can't be read, and
there are no fixes at all. If the error is about one finding, it names it.

## What it doesn't do

- It doesn't decide whether a path is open. `transform` and Stave do that.
- It doesn't say the account is safe. A fix closes one path from one principal.
  In the AssumeRole lab, for example, the intermediate role keeps its own finding.
- It doesn't prove the fix worked. Take a new snapshot after running the
  commands and check that the finding is gone.
- It doesn't call AWS, run commands or write files.
- It covers IAM and, below, two EC2 controls.

Undo can't bring back a policy version the fix deleted to make room: a managed
policy keeps at most 5. `Before` tells you when it does this.

## EC2

`ec2` does the same for EC2 findings. It reads the snapshot of `transform/ec2`.

```go
fixes, err := ec2.Remediate(ctx, db, assessment.Findings) // one Fix for each finding, in the same order
```

It has a fix for one control, `CTL.EC2.IMDSV2.001`: the instance still gives out
its role's keys without a token (IMDSv1). Its `Fix` has short fields to act on,
and `Details` with the full explanation. For a public instance with a role:

```
Problem:  An attacker could steal the keys of this server's role
Why:      It hands out role keys without a token. A software flaw could leak them to
          anyone on the internet.
Role:     web
Before:   1. Check whether software on this server still asks for its settings or keys
          without a token. Go if every Sum is 0. If any is above 0, update that software
          first, or it will stop getting them. An empty answer is not a go: the server
          may have been off.
          aws cloudwatch get-metric-statistics --region us-east-1 --namespace AWS/EC2 --metric-name MetadataNoToken --dimensions Name=InstanceId,Value=i-0a1 --start-time 2026-12-12T00:00:00Z --end-time 2026-12-26T00:00:00Z --period 86400 --statistics Sum
Commands: aws ec2 modify-instance-metadata-options --region us-east-1 --instance-id i-0a1 --http-tokens required
Undo:     aws ec2 modify-instance-metadata-options --region us-east-1 --instance-id i-0a1 --http-tokens optional
Affects:  (none)
Notes:    If an Auto Scaling group or launch template made this server, fix it there too.
          This doesn't cancel stolen keys. If you suspect theft, check the role's use.
          Made from a snapshot taken at 2026-12-26T00:00:00Z.
          Take a new one if this server has changed since.
Details:  Instance i-0a1 in us-east-1 has a metadata service: a local address where ...
```

`NoFix` and errors work as in `iam`: with no safe command, `NoFix` is one short
sentence, such as "Decide whether this server needs a public IP", `Details` has
the full reason, and only `Instance` and `Control` are filled in beside them.

What it doesn't do:

- It has no command for a public IP (`CTL.EC2.PUBLIC.001`). Some instances need
  one, so a person has to decide. That finding stays until the address is removed.
- It never turns the metadata service on or off, and never changes the hop limit.
  It adds a check to `Before` when the hop limit may stop containers from getting
  credentials.
- It doesn't change launch templates, Auto Scaling groups or the account's
  default for new instances.
- It doesn't cover security groups, EBS, user data or IPv6.

## Licence

Apache 2.0: see [LICENSE](LICENSE). The test databases in `iam/testdata` come
from Bishop Fox's [iam-vulnerable](https://github.com/BishopFox/iam-vulnerable)
labs, MIT licensed: see [iam/testdata/LICENSE](iam/testdata/LICENSE).
