-- The library's data: plain text and templates, no decisions. rules.sql fills
-- in each %s, in order. These are TEMP tables: Remediate drops them again.

-- What Remediate was asked: one row, updated for each finding. found is transform's Group of that ARN, as JSON.
CREATE TEMP TABLE input (security_group TEXT, control TEXT, found TEXT, captured_at TEXT);

-- Each command. All take region and group ID first. The fix takes protocol,
-- --port with the ports or nothing, and range; undo takes the rule as JSON,
-- because only that form can have a description.
-- AWS refuses to revoke a rule that doesn't fit exactly, except in a default VPC.
-- https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RevokeSecurityGroupIngress.html
CREATE TEMP TABLE command_text (name TEXT PRIMARY KEY, template TEXT NOT NULL);
INSERT INTO command_text VALUES
  ('command', 'aws ec2 revoke-security-group-ingress --region %s --group-id %s --protocol %s%s --cidr %s'),
  ('undo', 'aws ec2 authorize-security-group-ingress --region %s --group-id %s --ip-permissions %s'),
  ('show', 'aws ec2 describe-security-groups --region %s --group-ids %s');

CREATE TEMP TABLE control_text (control TEXT PRIMARY KEY);
INSERT INTO control_text VALUES ('CTL.EC2.SG.SSH.INTERNAL.CIDR.001');

-- How far the rules reach, the worst one first: the problem, and the start of Why.
-- %s is the range, or how many there are.
CREATE TEMP TABLE reach_text (reach TEXT PRIMARY KEY, problem TEXT NOT NULL, why TEXT NOT NULL);
INSERT INTO reach_text VALUES
  ('everyone', 'SSH is open to the whole internet', 'This group lets anyone on the internet try to log in by SSH.'),
  ('public', 'SSH is open to public addresses', 'This group lets public addresses try to log in by SSH.'),
  ('private', 'SSH is open to a private address range', 'Every machine in %s can try to log in by SSH.'),
  ('private, unsure', 'SSH is open to a private address range', 'SSH is open to every machine in %s.');

-- Who gets in, the rest of Why. %s is the VPC, or how many there are.
CREATE TEMP TABLE who_text (who TEXT NOT NULL, private BOOLEAN NOT NULL, text TEXT NOT NULL);
INSERT INTO who_text VALUES
  ('another VPC', true, 'That includes another VPC: %s.'),
  ('other VPCs', true, 'That includes %s other VPCs.'),
  ('another VPC', false, 'Another VPC can try too: %s.'),
  ('other VPCs', false, '%s other VPCs can try too.'),
  ('unsure VPC', true, 'VPC %s may be able to connect.'),
  ('unsure VPC', false, 'VPC %s may be able to connect.'),
  ('unsure VPCs', true, '%s other VPCs may be able to connect.'),
  ('unsure VPCs', false, '%s other VPCs may be able to connect.'),
  ('own', true, 'They are in the same VPC.'),
  ('partly own', true, 'For some, the snapshot doesn''t show whose they are.'),
  ('unknown', true, 'The snapshot doesn''t show whose addresses they are.'),
  ('own', false, 'Private addresses can try too.'),
  ('partly own', false, 'Private addresses can try too.'),
  ('unknown', false, 'Private addresses can try too.');

-- The full text, for Details: the summary, the warnings and the reasons there is no fix.
CREATE TEMP TABLE message (name TEXT PRIMARY KEY, text TEXT NOT NULL);
INSERT INTO message VALUES
  ('summary', 'Security group %s in %s opens port 22, for SSH, to a range of addresses instead of to a security group. %s A range trusts every machine that has an address in it. A security group as the source trusts only the machines in that group, such as a bastion. This fix removes each rule named here, and no other.'),
  ('everyone', 'This is the whole internet, which is worse than a private range.'),
  ('public', 'This range has public addresses too, which is worse than only private ones.'),
  ('own', 'It has addresses of the group''s own VPC, %s.'),
  ('owner', 'It has addresses of VPC %s in account %s and region %s, connected through peering %s.'),
  ('unsure', 'VPC %s in account %s and region %s may be able to connect: its peering %s is active, but the snapshot doesn''t show every route.'),
  ('unknown', 'The snapshot doesn''t show whose addresses they are.'),
  ('partly unknown', 'For any other address in it, the snapshot doesn''t show whose it is.'),
  -- https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-security-groups.html
  ('ssh', 'If someone uses SSH from there, for example through a bastion, first add a rule for port 22 with the security group of the bastion as the source. For a bastion in a peered VPC that works only if the VPC is in the same region. Otherwise only a rule for the bastion''s own address is left, and Stave still reports that one.'),
  ('wide', 'A rule that opens more than port 22 is removed as a whole: what else it lets in is cut off too, unless another rule opens it too. First add a rule for only what is still needed.'),
  ('both', 'A range with public addresses and private ones is one rule, so removing it closes both.'),
  -- https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html
  ('sessions', 'AWS doesn''t cut off SSH sessions that are open when the rule is removed. To end them at once, use a network ACL or restart the machine.'),
  ('ipv6', 'Other rules of this group open port 22 to IPv6 ranges: %s. This fix doesn''t close them, and this finding isn''t about them: it goes away even if they stay open.'),
  ('prefix list', 'Other rules of this group open port 22 to a prefix list: %s. This fix doesn''t close them. The snapshot doesn''t have the ranges of a prefix list, so after the fix Stave can''t decide whether the problem is gone.'),
  ('public only', 'This finding isn''t about a rule that lets in only public IPv4 addresses on port 22. If the group has one, it isn''t named here, and it stays.'),
  ('undo', 'Undo adds the same rules again, with their descriptions. Each one gets a new rule ID, and any tags it had are gone.'),
  ('stale', 'This fix was made from the snapshot captured at %s. Check the current rules with %s: if they have changed since then, take a new snapshot instead of running this fix.'),
  ('unknown control', 'this library has no fix for %s'),
  ('not in snapshot', '%s is not in the snapshot'),
  ('no problem', 'the snapshot shows no rule on %s that opens port 22 to a private IPv4 range, so this finding was not made from this snapshot. Take a new snapshot and run Stave on that one');

-- The short text, for every other field. A warning or a reason has the same
-- name here as in message; some are two notes, to keep each one short.
CREATE TEMP TABLE short (name TEXT NOT NULL, text TEXT NOT NULL);
INSERT INTO short VALUES
  ('ssh', 'Check whether someone uses SSH from %s, for example through a bastion. Go if nobody does. If someone does, first add a rule with the security group of the bastion as the source.'),
  ('wide', 'Check whether something in %s uses more than SSH: its rule opens %s, and the fix cuts off all of that. Go if nothing does. If something does, first add a rule for only what it needs.'),
  ('both', 'Removing the rule closes both: its public addresses and its private ones.'),
  ('sessions', 'SSH sessions that are open now can go on: this stops only new ones.'),
  ('ipv6', 'This fix doesn''t close IPv6 range %s.'),
  ('prefix list', 'This fix doesn''t close prefix list %s on port 22.'),
  ('undo', 'After Undo, the rule has a new ID and none of its tags.'),
  ('stale', 'Made from a snapshot taken at %s.'),
  ('stale', 'Take a new one if this group has changed since.'),
  ('unknown control', 'Fix this one by hand: there is no ready fix for it'),
  ('not in snapshot', 'Take a new snapshot: this group is not in this one'),
  ('no problem', 'Take a new snapshot: this one doesn''t show this problem');
