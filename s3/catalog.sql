-- The library's data: plain text and templates, no decisions. rules.sql fills
-- in each %s, in order. These are TEMP tables: Remediate drops them again.

-- What Remediate was asked: one row, updated for each finding. ways is transform's Grants of that bucket, as JSON.
CREATE TEMP TABLE input (bucket TEXT, control TEXT, ways TEXT, captured_at TEXT, account_settings_read INTEGER);

-- Each command. All take the same shell words, region, bucket name and the
-- four settings of the snapshot, but 'account settings': region and account ID.
CREATE TEMP TABLE command_text (name TEXT PRIMARY KEY, template TEXT NOT NULL);
INSERT INTO command_text VALUES
  ('command', 'aws s3api put-public-access-block --region %s --bucket %s --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true'),
  ('undo', 'aws s3api put-public-access-block --region %s --bucket %s --public-access-block-configuration %s'),
  ('policy', 'aws s3api get-bucket-policy --region %s --bucket %s --query Policy --output text'),
  ('show', 'aws s3api get-public-access-block --region %s --bucket %s'),
  ('account settings', 'aws s3control get-public-access-block --region %s --account-id %s');

-- Each control: the field of transform it is about, and its text. also is the
-- note in the fix of another control that the same command closes.
CREATE TEMP TABLE control_text (control TEXT PRIMARY KEY, field TEXT NOT NULL, could TEXT NOT NULL, problem TEXT NOT NULL, why TEXT NOT NULL, also TEXT NOT NULL);
INSERT INTO control_text VALUES
  ('CTL.S3.PUBLIC.001', 'public_read', 'read files in',
   'Anyone on the internet can read files in this bucket',
   'They need no AWS login. They get the files through %s.',
   'The same command also stops anyone from reading its files.'),
  ('CTL.S3.PUBLIC.LIST.001', 'public_list', 'see the names of the files in',
   'Anyone on the internet can list the files in this bucket',
   'They get the list through %s. It shows the names of the files, not their content.',
   'The same command also stops anyone from listing its files.');

-- The full text, for Details: the summary, the warnings and the reasons there is no fix.
CREATE TEMP TABLE message (name TEXT PRIMARY KEY, text TEXT NOT NULL);
INSERT INTO message VALUES
  ('summary', 'Anyone on the internet can %s bucket %s in %s, without an AWS login. What lets them: %s. This fix turns on all four Public Access Block settings of the bucket. The policy and the ACL stay as they are, but S3 no longer lets the public in through them.'),
  ('also', 'This finding and the other one on this bucket have the same fix: running the command once closes both.'),
  ('website', 'If this bucket is a public website or download page, this fix takes it offline. Don''t run it then.'),
  ('other accounts', 'If another AWS account uses this bucket through its policy, this fix cuts that account off too, even if the policy names it: S3 then lets only AWS services and the bucket''s own account use a bucket with a public policy. See the policy with `%s`.'),
  ('other accounts, ACL only', 'The snapshot shows no public way in through the bucket policy. If S3 still counts the policy as public, this fix cuts off every other AWS account that uses the bucket through it, even one that the policy names. See the policy with `%s`. The error NoSuchBucketPolicy means that there is none.'),
  ('uploads', 'After the fix, S3 refuses an upload that asks for a public ACL. Software that uploads files that way will get an error.'),
  ('policy saves', 'After the fix, S3 refuses to save a public bucket policy, even the one that is there now. A deployment tool such as Terraform that saves the policy again will get an error.'),
  ('account settings', 'The snapshot doesn''t have the account-wide Public Access Block. If it is on, it may already block this bucket. See it with `%s`. The error NoSuchPublicAccessBlockConfiguration means that it is not set.'),
  ('undo', 'Undo puts the four settings back as the snapshot has them, which makes the bucket public again.'),
  ('stale', 'This fix was made from the snapshot captured at %s. Check the current settings with `%s`: if they have changed since then, take a new snapshot instead of running this fix.'),
  ('unknown control', 'this library has no fix for %s'),
  ('not in snapshot', '%s is not in the snapshot'),
  ('no way in', 'the snapshot shows no way for anyone on the internet to %s %s, so this finding was not made from this snapshot. Take a new snapshot and run Stave on that one');

-- The short text, for every other field. A warning or a reason has the same
-- name here as in message; some are two notes, to keep
-- each one short, and 'policy saves' is only in Details.
CREATE TEMP TABLE short (name TEXT NOT NULL, text TEXT NOT NULL);
INSERT INTO short VALUES
  ('policy', 'its bucket policy'),
  ('acl', 'its ACL'),
  ('website', 'Check whether this bucket is a public website or download page. Go if it isn''t. If it is, stop: this fix takes it offline.'),
  ('other accounts', 'Check whether another AWS account uses this bucket through its policy. Go if none does. If one does, don''t run this fix yet: it cuts that account off too, even if the policy names it.'),
  ('other accounts, ACL only', 'Check whether another AWS account uses this bucket through its policy. Go if none does, or if the answer is NoSuchBucketPolicy. If one does, don''t run this fix yet: it can cut that account off too, even if the policy names it.'),
  ('uploads', 'After the fix, an upload that asks for a public ACL is refused.'),
  ('account settings', 'The account-wide setting wasn''t read. It may already block this bucket.'),
  ('account settings', 'To see it: %s'),
  ('undo', 'Undo makes this bucket public again.'),
  ('stale', 'Made from a snapshot taken at %s.'),
  ('stale', 'Take a new one if this bucket has changed since.'),
  ('unknown control', 'Fix this one by hand: there is no ready fix for it'),
  ('not in snapshot', 'Take a new snapshot: this bucket is not in this one'),
  ('no way in', 'Take a new snapshot: this one doesn''t show this problem');
