-- The library's data: plain text and templates, no decisions. rules.sql fills
-- in each %s, in order. These are TEMP tables: Remediate drops them again.

-- What Remediate was asked: one row, updated for each finding. found is transform's Database of that ARN, as JSON.
CREATE TEMP TABLE input (database TEXT, control TEXT, found TEXT, captured_at TEXT);

-- Each command. All take two shell words: region, and the name of what the
-- command is about: the database, its cluster or a security group.
-- AWS changes this setting at once. The option that asks for that is left out on
-- purpose: it also applies every other waiting change, which can take the
-- database down.
-- https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBInstance.html
-- https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ModifyInstance.ApplyImmediately.html
CREATE TEMP TABLE command_text (name TEXT PRIMARY KEY, template TEXT NOT NULL);
INSERT INTO command_text VALUES
  ('command', 'aws rds modify-db-instance --region %s --db-instance-identifier %s --no-publicly-accessible'),
  ('undo', 'aws rds modify-db-instance --region %s --db-instance-identifier %s --publicly-accessible'),
  ('show', 'aws rds describe-db-instances --region %s --db-instance-identifier %s'),
  ('group', 'aws ec2 describe-security-groups --region %s --group-ids %s'),
  -- json, because text shows a missing value as None, which looks like "none"
  ('cluster', 'aws rds describe-db-clusters --region %s --db-cluster-identifier %s --query ''DBClusters[0].StorageEncryptionType'' --output json');

-- Each control and what it is about.
CREATE TEMP TABLE control_text (control TEXT PRIMARY KEY, topic TEXT NOT NULL);
INSERT INTO control_text VALUES
  ('CTL.RDS.PUBLIC.001', 'public'),
  ('CTL.RDS.ENCRYPT.001', 'encrypt'),
  ('CTL.RDS.INCOMPLETE.001', 'incomplete');

-- Each Inbound of transform: why the public address matters. None may say that
-- the database can be reached: the snapshot has no route tables.
CREATE TEMP TABLE inbound_text (inbound TEXT PRIMARY KEY, why TEXT NOT NULL);
INSERT INTO inbound_text VALUES
  ('anyone', 'Its security group lets anyone on the internet try to connect.'),
  ('some public', 'Its security group lets in some public addresses.'),
  ('not certain', 'The snapshot can''t tell whether its security group lets the internet in.'),
  ('no public', 'Its security group keeps the internet out now, but one new rule could let it in.');

-- The full text, for Details: the summary, the warnings and the reasons there is no fix.
CREATE TEMP TABLE message (name TEXT PRIMARY KEY, text TEXT NOT NULL);
INSERT INTO message VALUES
  ('summary', 'Database %s in %s has a public address: its PubliclyAccessible is true. %s %s The snapshot has no route tables and no network ACLs, so it doesn''t show whether the internet has a way to the database. This fix takes the public address away.'),
  ('no rule', 'None of its rules is for the port of the database.'),
  ('prefix list', 'The snapshot doesn''t have the ranges of a prefix list.'),
  ('no port', 'The snapshot doesn''t have the port of the database, so it can''t tell whether a rule for some ports is about it.'),
  ('outside', 'If something outside the VPC connects to the database, such as an office, a laptop or another provider, it will lose the connection. Don''t run this fix then.'),
  ('at once', 'AWS makes this change at once, not in the next maintenance window. Don''t add the option that applies changes immediately: it also applies every other waiting change of this database, which can take it down.'),
  ('group', 'The fix doesn''t change any security group. A rule that lets the internet in stays, and counts again as soon as the database has a public address.'),
  ('undo', 'Undo gives the database a public address again. It can be a different one than before.'),
  ('stale', 'This fix was made from the snapshot captured at %s. Check the current settings with %s: if they have changed since then, take a new snapshot instead of running this fix.'),
  ('unknown control', 'this library has no fix for %s'),
  ('not in snapshot', '%s is not in the snapshot'),
  ('no problem', 'the snapshot doesn''t show this problem on %s, so this finding was not made from this snapshot. Take a new snapshot and run Stave on that one'),
  -- https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.Encryption.html
  -- https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/blue-green-deployments-creating.html
  -- https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ReadRepl.html
  ('encrypt', 'Database %s in %s is not encrypted, and an existing database can''t be encrypted in place. AWS has three ways to a new, encrypted one:

1. Use a blue/green deployment with a KMS key: AWS keeps the encrypted copy in sync until you switch over, which means the least downtime.

2. Create an encrypted read replica in the same region with a KMS key, and promote it when it has caught up.

3. Restore a snapshot, or a point in time, to a new database with a KMS key.

After 2 and 3 the application has to move to the new database. With a blue/green deployment the switchover does that: the new database takes over the old name and endpoint. 1 and 2 need automatic backups to be on, and an engine that supports them.'),
  -- https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBCluster.html
  -- https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Overview.Encryption.html
  ('aurora', 'The snapshot can''t tell whether Aurora database %s in %s is encrypted. RDS says StorageEncrypted false for a cluster that isn''t encrypted, and also for one that is encrypted with a key that AWS owns, the default of new clusters. Only StorageEncryptionType of its cluster %s tells: `%s`. The answers:

"sse-rds": it is encrypted with a key that AWS owns. There is nothing to fix.

"sse-kms": it is encrypted with a KMS key, one that AWS manages or your own. There is nothing to fix.

"none": it isn''t encrypted. It can''t be encrypted in place: use a blue/green deployment with a KMS key, or restore a snapshot of it to a new cluster with a KMS key.

null: no answer. Update the AWS CLI and ask again.'),
  -- https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/modify-multi-az-db-cluster.html
  ('public, cluster', 'Database %s in %s has a public address, but it belongs to Multi-AZ DB cluster %s. AWS doesn''t let anyone modify one database of such a cluster, and modify-db-cluster has no option for this setting. AWS describes it only as Public access in the console, where you modify the cluster. First check that nothing outside the VPC connects to the cluster: it would lose the connection.'),
  ('encrypt, cluster', 'Database %s in %s is not encrypted, and it belongs to Multi-AZ DB cluster %s. The ways that AWS has to encrypt an existing database don''t apply to such a cluster. Create a new, encrypted cluster, move the data to it, and then the application.');

-- The short text, for every other field. A warning or a reason has the same
-- name here as in message; some are two notes, to keep each one short.
CREATE TEMP TABLE short (name TEXT NOT NULL, text TEXT NOT NULL);
INSERT INTO short VALUES
  ('problem', 'This database has a public address'),
  ('outside', 'Check whether something outside the VPC connects to this database, such as an office, a laptop or another provider. Go if nothing does. If something does, stop: it will lose the connection.'),
  ('group', 'The fix doesn''t change the security group.'),
  ('see group', 'To see security group %s: %s'),
  ('undo', 'After Undo, the public address can be a different one.'),
  ('stale', 'Made from a snapshot taken at %s.'),
  ('stale', 'Take a new one if this database has changed since.'),
  ('unknown control', 'Fix this one by hand: there is no ready fix for it'),
  ('not in snapshot', 'Take a new snapshot: this database is not in this one'),
  ('no problem', 'Take a new snapshot: this one doesn''t show this problem'),
  ('encrypt', 'Make a new, encrypted database: this one can''t be changed'),
  ('aurora', 'Check its cluster: the snapshot can''t tell if it''s encrypted'),
  ('public, cluster', 'Turn off public access of its cluster in the AWS console'),
  ('encrypt, cluster', 'Move the data to a new, encrypted cluster');
