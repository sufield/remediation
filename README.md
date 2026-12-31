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
  role's trust policy: a new inline policy on the principal that denies
  that action, on every resource. A trust policy is never edited.
- `sts:AssumeRole`, however it is granted: always a deny, on only the roles the
  finding is about. No policy that allows it is edited, so the principal can
  still assume any other role it could before.

**A deny protects itself.** A principal with `iam:*` could delete the new policy and
go on. So the same policy also denies the only two actions that can remove it, on the
principal's own ARN: `iam:DeleteUserPolicy` and `iam:PutUserPolicy` for a user,
`iam:DeleteRolePolicy` and `iam:PutRolePolicy` for a role. Every deny has this, whatever
the principal is allowed to do.

- The principal can't change any of its own inline policies any more. So someone else
  should run the fix and its Undo: `Details` says so.
- It doesn't stop another user or role that can change the principal, also one that the
  principal makes or takes over itself. That way in has its own finding, if the snapshot
  shows it.
- A deny from an older version of this library doesn't protect itself. If the principal
  can remove it, the finding is open again, and the new fix adds a second policy.

**A deny has to fit.** [AWS allows](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html)
2,048 characters for all inline policies of a user together, and 10,240 for a role, not
counting white space. A deny takes about 200 to 350, more if it names many roles, so a
user has room for about 8.

- One that doesn't fit beside the inline policies in the snapshot gets a `NoFix`.
  `Details` has the numbers, and names the policies to remove or narrow instead.
- One that fits alone, but not with the denies of the principal's earlier fixes in the
  same call, keeps its command. `Before` says that AWS may refuse it once those have been
  run, and that removing or narrowing the policy that allows the action is better.
- Only the snapshot and new denies count, not what an edit in a fix saves.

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
the EC2 snapshot in the same way, for S3 findings `s3.Remediate` with the S3
snapshot, for Lambda findings `lambda.Remediate` with the Lambda snapshot, for
RDS findings `rds.Remediate` with the RDS snapshot, and for findings about SSH in
security groups `vpc.Remediate` with the VPC snapshot.

## A real fix

The privesc3 lab, with a stronger role added for the user to pass:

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
  Another way to the same access may stay open, such as a role that the principal can
  assume: `Details` says so.
  In the AssumeRole lab, for example, the intermediate role keeps its own finding.
- It doesn't prove the fix worked. Take a new snapshot after running the
  commands and check that the finding is gone.
- It doesn't call AWS, run commands or write files.
- It covers IAM and, below, two EC2 controls, two S3 controls, one Lambda control,
  three RDS controls and one VPC control.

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
          whoever can reach the server.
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
- It doesn't cover security groups, EBS, user data or IPv6. So it doesn't know which
  ports are open, or who can reach the server: `Details` says so for a public IP.

## S3

`s3` does the same for S3 findings. It reads the snapshot of `transform/s3`, and
takes what is open, and through what, from its `Grants`.

```go
fixes, err := s3.Remediate(ctx, db, assessment.Findings) // one Fix for each finding, in the same order
```

It has one fix for two controls: `CTL.S3.PUBLIC.001`, anyone on the internet can
read files in the bucket, and `CTL.S3.PUBLIC.LIST.001`, anyone can list them. It
turns on all four Public Access Block settings of the bucket. For a bucket with
both findings, the fix of the second one:

```
Problem:  Anyone on the internet can list the files in this bucket
Why:      They get the list through its bucket policy and its ACL. It shows the names of
          the files, not their content.
Closes:   CTL.S3.PUBLIC.001, CTL.S3.PUBLIC.LIST.001
Before:   1. Check whether this bucket is a public website or download page. Go if it
          isn't. If it is, stop: this fix takes it offline.
          2. Check whether another AWS account uses this bucket through its policy. Go if
          none does. If one does, don't run this fix yet: it cuts that account off too,
          even if the policy names it.
          aws s3api get-bucket-policy --region us-east-1 --bucket web --query Policy --output text
Commands: aws s3api put-public-access-block --region us-east-1 --bucket web --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
Undo:     aws s3api put-public-access-block --region us-east-1 --bucket web --public-access-block-configuration BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false
Affects:  (none)
Notes:    The same command also stops anyone from reading its files.
          After the fix, an upload that asks for a public ACL is refused.
          Undo makes this bucket public again.
          Made from a snapshot taken at 2026-12-26T00:00:00Z.
          Take a new one if this bucket has changed since.
Details:  Anyone on the internet can see the names of the files in bucket web in ...
```

`Closes` lists every control that the command closes on that bucket. Two fixes
with the same `Bucket` and more than one control in `Closes` are one job: show
them together and run the command once.

If the snapshot lacks the account-wide setting, which may already block the
bucket, two notes say so and give the command that shows it.

`NoFix` and errors work as in `iam`. A finding that the snapshot shows no open way
for gets a `NoFix`: the two don't belong together.

What it doesn't do:

- It doesn't change the bucket policy, the ACL or the account-wide setting.
- It doesn't read the policy to look for other accounts: that is a check in
  `Before`.
- It doesn't cover access points.

## Lambda

`lambda` does the same for Lambda findings. It reads the snapshot of
`transform/lambda`, and takes the function URLs, and who gets in, from its `URLs`.

```go
fixes, err := lambda.Remediate(ctx, db, assessment.Findings) // one Fix for each finding, in the same order
```

It has a fix for one control, `CTL.LAMBDA.URL.AUTH.001`: the function has a URL
that doesn't ask for a login. It sets `AuthType` to `AWS_IAM` on each URL that has
`NONE`, the function's own and those of its aliases, with one command and one undo
for each. For a function with two open URLs:

```
Problem:  This function has a URL that doesn't ask for a login
Why:      Anyone on the internet can run this function.
Before:   1. Check whether a browser, a webhook or another service calls one of these 2
          URLs without signing its requests. Go if none does. If one does, stop: it will
          get an error.
Commands: aws lambda update-function-url-config --region us-east-1 --function-name web --auth-type AWS_IAM
          aws lambda update-function-url-config --region us-east-1 --function-name web --qualifier prod --auth-type AWS_IAM
Undo:     aws lambda update-function-url-config --region us-east-1 --function-name web --auth-type NONE
          aws lambda update-function-url-config --region us-east-1 --function-name web --qualifier prod --auth-type NONE
Affects:  (none)
Notes:    After the fix, callers must sign their requests and have permission.
          The fix doesn't change the policy. It may still let another AWS account in.
          That can happen if it lets everyone in without lambda:FunctionUrlAuthType NONE.
          To see the policy of the function: aws lambda get-policy --region us-east-1 --function-name web --query Policy --output text
          To see the policy of alias prod: aws lambda get-policy --region us-east-1 --function-name web --qualifier prod --query Policy --output text
          Undo makes this function public again.
          Made from a snapshot taken at 2026-12-26T00:00:00Z.
          Take a new one if this function has changed since.
Details:  Function web in us-east-1 has a URL that doesn't ask callers to sign ...
```

`Why` depends on the policy: it lets anyone in, it may, or it keeps callers out for
now. With several URLs it follows the most open one, and `Details` lists each.

`NoFix` and errors work as in `iam`. A finding on a function without a `NONE` URL in
the snapshot gets a `NoFix`: the two don't belong together.

What it doesn't do:

- It doesn't change the policy, and never touches a URL that already has `AWS_IAM`.
- It doesn't know who calls the URL: that is a check in `Before`.
- It has no fix for `CTL.LAMBDA.INCOMPLETE.001`, which Stave reports on every
  function because the snapshot has only what the URL control reads.

## RDS

`rds` does the same for RDS findings. It reads the snapshot of `transform/rds`, and
takes what the security groups let in from its `Database`.

```go
fixes, err := rds.Remediate(ctx, db, assessment.Findings) // one Fix for each finding, in the same order
```

It has a fix for one control, `CTL.RDS.PUBLIC.001`: the database has a public
address. For TerraGoat's database:

```
Problem:  This database has a public address
Why:      Its security group keeps the internet out now, but one new rule could let
          it in.
Before:   1. Check whether something outside the VPC connects to this database, such as an
          office, a laptop or another provider. Go if nothing does. If something does,
          stop: it will lose the connection.
Commands: aws rds modify-db-instance --region us-west-2 --db-instance-identifier rds-000000000000-acme-dev --no-publicly-accessible
Undo:     aws rds modify-db-instance --region us-west-2 --db-instance-identifier rds-000000000000-acme-dev --publicly-accessible
Affects:  (none)
Notes:    The fix doesn't change the security group.
          After Undo, the public address can be a different one.
          Made from a snapshot taken at 2026-12-28T00:00:00Z.
          Take a new one if this database has changed since.
Details:  Database rds-000000000000-acme-dev in us-west-2 has a public address: its ...
```

`Why` depends on the security groups: they let anyone in, or some public addresses,
or they keep the internet out now, or the snapshot can't tell. `Details` names each
group and rule. If a rule lets the internet in, or may do so, a note gives the
command that shows its group.

The command has no `--apply-immediately`: AWS makes this change at once without it,
and with it also applies every other waiting change, which can take the database
down.

Two controls always get a `NoFix`, which works as in `iam`:

- `CTL.RDS.ENCRYPT.001`: an existing database can't be encrypted in place.
  `Details` names the three ways of AWS to a new, encrypted one.
- `CTL.RDS.INCOMPLETE.001`: for an Aurora database that may be encrypted with a key
  that AWS owns, `Details` has the command that tells, and what each answer means.

What it doesn't do:

- It doesn't say that the database can be reached: the snapshot has no route tables
  and no network ACLs.
- It doesn't change a security group.
- It has no command for a database in a Multi-AZ DB cluster: AWS doesn't let anyone
  modify one database of such a cluster.

## VPC

`vpc` does the same for security groups that open SSH to private addresses. It
reads the snapshot of `transform/vpc`, and takes the rules, and whose addresses they
let in, from its `Group`.

```go
fixes, err := vpc.Remediate(ctx, db, assessment.Findings) // one Fix for each finding, in the same order
```

It has a fix for one control, `CTL.EC2.SG.SSH.INTERNAL.CIDR.001`: SSH is open to a
private address range instead of to a security group. It revokes each rule that does
that, exactly that rule, with one command and one undo for each. For the prod group
of CloudGoat's vpc_peering_overexposed:

```
Problem:  SSH is open to a private address range
Why:      Every machine in 10.10.0.0/16 can try to log in by SSH. That includes another
          VPC: dev-vpc-labprobe1.
Before:   1. Check whether someone uses SSH from 10.10.0.0/16, for example through a
          bastion. Go if nobody does. If someone does, first add a rule with the security
          group of the bastion as the source.
Commands: aws ec2 revoke-security-group-ingress --region us-east-1 --group-id sg-0000000000000016b --protocol tcp --port 22 --cidr 10.10.0.0/16
Undo:     aws ec2 authorize-security-group-ingress --region us-east-1 --group-id sg-0000000000000016b --ip-permissions '[{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"10.10.0.0/16"}]}]'
Affects:  VPC dev-vpc-labprobe1 (vpc-00000000000000158), through peering pcx-0000000000000016d
Notes:    SSH sessions that are open now can go on: this stops only new ones.
          After Undo, the rule has a new ID and none of its tags.
          Made from a snapshot taken at 2026-12-28T00:00:00Z.
          Take a new one if this group has changed since.
Details:  Security group sg-0000000000000016b in us-east-1 opens port 22, for SSH, to a ...
```

If a rule is also open to public addresses, `Problem` and `Why` say so first.
`Affects` names each VPC whose addresses a rule lets in. One that has a peering, but
not every route in the snapshot, "may be able to connect". If the snapshot doesn't
show whose addresses they are, `Why` or `Details` says so. A rule that opens more
than port 22 gets its own check in `Before`, because the fix cuts off the rest too.

`NoFix` and errors work as in `iam`. A finding on a group without such a rule in the
snapshot gets a `NoFix`: the two don't belong together.

What it doesn't do:

- It doesn't close port 22 for IPv6 ranges or prefix lists: a note names each one.
  With a prefix list, Stave can't decide after the fix whether the problem is gone.
- It doesn't name a rule that lets in only public IPv4 addresses. The control isn't
  about those.
- It doesn't add the rule for a bastion, and doesn't know who uses SSH: that is a
  check in `Before`.

## Licence

Apache 2.0: see [LICENSE](LICENSE). The test databases in `iam/testdata` come
from Bishop Fox's [iam-vulnerable](https://github.com/BishopFox/iam-vulnerable)
labs, MIT licensed: see [iam/testdata/LICENSE](iam/testdata/LICENSE).
