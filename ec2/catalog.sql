-- The library's data: plain text and templates, no decisions. rules.sql fills
-- in each %s, in order. These are TEMP tables: Remediate drops them again.

-- What Remediate was asked: one row. observation is transform's output, as JSON.
CREATE TEMP TABLE input (instance TEXT, control TEXT, captured_at TEXT, observation TEXT);

-- Each command. All take the same shell words: region, instance ID, then the
-- start and end of the 14 days before the snapshot.
CREATE TEMP TABLE command_text (name TEXT PRIMARY KEY, template TEXT NOT NULL);
INSERT INTO command_text VALUES
  ('command', 'aws ec2 modify-instance-metadata-options --region %s --instance-id %s --http-tokens required'),
  ('undo', 'aws ec2 modify-instance-metadata-options --region %s --instance-id %s --http-tokens optional'),
  ('recent use', 'aws cloudwatch get-metric-statistics --region %s --namespace AWS/EC2 --metric-name MetadataNoToken --dimensions Name=InstanceId,Value=%s --start-time %s --end-time %s --period 86400 --statistics Sum'),
  ('show', 'aws ec2 describe-instances --region %s --instance-ids %s --query ''Reservations[].Instances[].MetadataOptions''');

-- The summary, the warnings and the reasons there is no fix.
CREATE TEMP TABLE message (name TEXT PRIMARY KEY, text TEXT NOT NULL);
INSERT INTO message VALUES
  ('summary', 'Instance %s in %s has a metadata service: a local address where software on the instance gets its settings and, if it has a role, that role''s keys. Today it answers requests that carry no token (IMDSv1). %s%s This fix makes it require a token (IMDSv2), which an attacker using such a flaw usually can''t get.'),
  ('profile', 'A flaw in software on the instance could let an attacker read the keys of the role in its instance profile, %s, and act as that role.'),
  ('no profile', 'A flaw in software on the instance could let an attacker read what it answers. The instance has no instance profile, so there are no role keys to steal today, but there would be if a role were added.'),
  ('public', ' The instance also has a public IP, so anyone on the internet may be able to reach it.'),
  ('old software', 'Software on this instance that still uses IMDSv1 will stop getting answers from the metadata service: its region, instance ID and other settings, and any role credentials. See its use of IMDSv1 in the 14 days before the snapshot with `%s`: if any total (Sum) is above 0, update that software first. An empty answer is not proof: the instance may have been stopped.'),
  ('hop limit 1', 'The hop limit of this instance is 1, so containers on it may not be able to get credentials. If it runs containers, the hop limit may need to be 2. That is a separate decision, and this fix doesn''t change it.'),
  ('hop limit missing', 'The snapshot doesn''t say what the hop limit of this instance is. If it is 1, containers on the instance may not be able to get credentials, and if it runs containers, the hop limit may need to be 2. That is a separate decision, and this fix doesn''t change it.'),
  ('template', 'If an Auto Scaling group or launch template created this instance, change it there too, or the next instance will have the same problem. The account''s default for new instances is also a separate setting.'),
  ('stolen keys', 'This doesn''t cancel keys that were already stolen. If you suspect that, review how the role was used.'),
  ('stale', 'This fix was made from the snapshot captured at %s. Check the current setting with `%s`: if it has changed since then, take a new snapshot instead of running this fix.'),
  ('unknown control', 'this library has no fix for %s'),
  ('not in snapshot', '%s is not in the snapshot'),
  ('gone', '%s is %s, so there is nothing left to fix'),
  ('public IP', 'there is no command for the public IP of %s: some instances need a public address, and removing it can take a service offline, so a person has to decide. Requiring IMDSv2 is what stops the key theft path (CTL.EC2.IMDSV2.001). This finding stays until the address is removed'),
  ('tokens required', '%s already requires tokens (IMDSv2)'),
  ('endpoint disabled', 'the metadata service of %s is turned off, so IMDSv1 can''t be used on it');
