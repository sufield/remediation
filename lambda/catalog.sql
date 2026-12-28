-- The library's data: plain text and templates, no decisions. rules.sql fills
-- in each %s, in order. These are TEMP tables: Remediate drops them again.

-- What Remediate was asked: one row, updated for each finding. urls is transform's URLs of that function, as JSON.
CREATE TEMP TABLE input (function TEXT, control TEXT, urls TEXT, captured_at TEXT);

-- Each command, for one URL. All take the same shell words: region, function
-- name, and --qualifier with the alias or nothing.
CREATE TEMP TABLE command_text (name TEXT PRIMARY KEY, template TEXT NOT NULL);
INSERT INTO command_text VALUES
  ('command', 'aws lambda update-function-url-config --region %s --function-name %s%s --auth-type AWS_IAM'),
  ('undo', 'aws lambda update-function-url-config --region %s --function-name %s%s --auth-type NONE'),
  ('policy', 'aws lambda get-policy --region %s --function-name %s%s --query Policy --output text'),
  ('show', 'aws lambda get-function-url-config --region %s --function-name %s%s');

-- Each control and its problem.
CREATE TEMP TABLE control_text (control TEXT PRIMARY KEY, problem TEXT NOT NULL);
INSERT INTO control_text VALUES
  ('CTL.LAMBDA.URL.AUTH.001', 'This function has a URL that doesn''t ask for a login');

-- Each Access of transform, the most open one first: why it matters, and what Details says of one URL.
CREATE TEMP TABLE access_text (rank INTEGER PRIMARY KEY, access TEXT NOT NULL, why TEXT NOT NULL, one TEXT NOT NULL);
INSERT INTO access_text VALUES
  (1, 'open', 'Anyone on the internet can run this function.', 'anyone on the internet can run this function'),
  (2, 'not certain', 'Its policy may let anyone in. The snapshot can''t tell.', 'its policy may let anyone in, but the snapshot can''t tell'),
  (3, 'not open', 'Its policy keeps callers out now, so one change to the policy would make it public.',
   'its policy, or the lack of one, keeps callers out now, so one change to the policy would make it public');

-- The full text, for Details: the summary, the warnings and the reasons there is no fix.
CREATE TEMP TABLE message (name TEXT PRIMARY KEY, text TEXT NOT NULL);
INSERT INTO message VALUES
  ('summary', 'Function %s in %s has a URL that doesn''t ask callers to sign their requests: its AuthType is NONE. %s This fix sets AuthType to AWS_IAM on each URL that has NONE.'),
  ('one URL', 'The function''s own URL'),
  ('one URL, alias', 'The URL of alias %s'),
  ('callers', 'If a browser, a webhook or another service calls the URL without signing its requests, it will get an error after this fix. Don''t run it then.'),
  ('signing', 'After the fix, AWS answers only a caller that signs its requests with AWS credentials and has permission to call the URL.'),
  ('policy', 'The fix doesn''t change any policy. If a policy lets everyone in without the condition lambda:FunctionUrlAuthType NONE, someone with another AWS account may still be able to call the function. An alias has its own policy. See the policy of each URL that is fixed with %s. The error ResourceNotFoundException means that there is none. AWS itself adds a statement for lambda:InvokeFunction with the condition lambda:InvokedViaFunctionUrl instead: that one alone lets nobody in.'),
  ('undo', 'Undo sets AuthType back to NONE on the same URLs. Who gets in is then up to the policy alone.'),
  ('undo, open', 'Undo sets AuthType back to NONE on the same URLs, which makes the function public again.'),
  ('stale', 'This fix was made from the snapshot captured at %s. Check the current settings with %s: if they have changed since then, take a new snapshot instead of running this fix.'),
  ('unknown control', 'this library has no fix for %s'),
  ('not in snapshot', '%s is not in the snapshot'),
  ('no open URL', 'the snapshot shows no URL with AuthType NONE on %s, so this finding was not made from this snapshot. Take a new snapshot and run Stave on that one');

-- The short text, for every other field. A warning or a reason has the same
-- name here as in message; some are two notes, to keep each one short.
CREATE TEMP TABLE short (name TEXT NOT NULL, text TEXT NOT NULL);
INSERT INTO short VALUES
  ('callers', 'Check whether a browser, a webhook or another service calls %s without signing its requests. Go if none does. If one does, stop: it will get an error.'),
  ('signing', 'After the fix, callers must sign their requests and have permission.'),
  ('policy', 'The fix doesn''t change the policy. It may still let another AWS account in.'),
  ('policy', 'That can happen if it lets everyone in without lambda:FunctionUrlAuthType NONE.'),
  ('see policy', 'To see the policy of the function: %s'),
  ('see policy, alias', 'To see the policy of alias %s: %s'),
  ('undo', 'Undo sets it back: the URL doesn''t ask for a login then.'),
  ('undo, open', 'Undo makes this function public again.'),
  ('stale', 'Made from a snapshot taken at %s.'),
  ('stale', 'Take a new one if this function has changed since.'),
  ('unknown control', 'Fix this one by hand: there is no ready fix for it'),
  ('not in snapshot', 'Take a new snapshot: this function is not in this one'),
  ('no open URL', 'Take a new snapshot: this one doesn''t show this problem');
