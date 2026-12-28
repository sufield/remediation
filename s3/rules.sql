-- The library's decisions, one view each, in the order they are made. They
-- read the snapshot (s3_bucket) and catalog.sql, and write nothing to either.
-- What is open, and through what, is transform's answer: nothing here opens a
-- policy or an ACL. transform has already refused a snapshot with a missing or
-- unknown setting, or with a bucket stored twice.

-- The bucket to fix.
CREATE TEMP VIEW bucket AS
SELECT b.* FROM input i JOIN s3_bucket b ON b.arn = i.bucket;

-- Every open way into the bucket, with the control it is about.
CREATE TEMP VIEW way AS
SELECT w.key AS n, c.control, w.value ->> 'Source' AS source, w.value ->> 'Statement' AS statement
FROM input i, json_each(i.ways) w JOIN control_text c ON c.field = w.value ->> 'Field';

-- Why there is no fix, the first reason that holds; no row if there is a fix.
CREATE TEMP VIEW no_fix AS
SELECT s.text AS short, CASE r.name WHEN 'unknown control' THEN printf(m.text, r.control)
                                    WHEN 'not in snapshot' THEN printf(m.text, r.bucket)
                                    ELSE printf(m.text, r.could, r.bucket) END AS text
FROM (SELECT i.control, i.bucket, c.could,
             CASE WHEN c.control IS NULL THEN 'unknown control'
                  WHEN NOT EXISTS (SELECT 1 FROM bucket) THEN 'not in snapshot'
                  WHEN i.control NOT IN (SELECT control FROM way) THEN 'no way in' END AS name
      FROM input i LEFT JOIN control_text c ON c.control = i.control) r
JOIN message m ON m.name = r.name JOIN short s ON s.name = r.name;

-- Every command line, each word quoted for bash and zsh here and nowhere else.
CREATE TEMP VIEW shell AS
SELECT t.name, printf(t.template, words ->> 0, words ->> 1, words ->> 2) AS line
FROM command_text t,
     -- bare if it has only characters the shell leaves alone, else in single quotes, with ' written as '\''
     (SELECT w.for_account, (SELECT json_group_array(iif(v.value <> '' AND v.value NOT GLOB '*[^a-zA-Z0-9_+=,.@:/-]*', v.value,
                                                         '''' || replace(v.value, '''', '''\''''') || '''') ORDER BY v.key)
                             FROM json_each(w.list) v) AS words
      FROM (SELECT 1 AS for_account, json_array(region, account_id) AS list FROM bucket
            UNION ALL
            SELECT 0, json_array(region, name, printf('BlockPublicAcls=%s,IgnorePublicAcls=%s,BlockPublicPolicy=%s,RestrictPublicBuckets=%s',
                                                      iif(block_public_acls, 'true', 'false'), iif(ignore_public_acls, 'true', 'false'),
                                                      iif(block_public_policy, 'true', 'false'), iif(restrict_public_buckets, 'true', 'false'))) FROM bucket) w)
WHERE for_account = (t.name = 'account settings');

-- What lets anyone in for this finding: the sources for Why, and each statement for Details.
CREATE TEMP VIEW source AS
SELECT (SELECT group_concat(s.text, ' and ' ORDER BY s.rowid) FROM short s
        WHERE s.name IN (SELECT w.source FROM way w WHERE w.control = i.control)) AS sources,
       (SELECT group_concat(s.text || CASE WHEN w.statement = '' THEN '' ELSE ' (statement ' || w.statement || iif(w.statement GLOB '#*', ', counted from 0)', ')') END, ' and ' ORDER BY w.n)
        FROM way w JOIN short s ON s.name = w.source WHERE w.control = i.control) AS ways
FROM input i;

-- What to know, in order of n: a check to do before running, or a note.
-- command is the command of a check, or what fills the %s in the short text of a note.
CREATE TEMP VIEW warning AS
SELECT 1 AS n, 'before' AS kind, name, text, '' AS command FROM message WHERE name = 'website'
UNION ALL
SELECT 2, 'before', m.name, printf(m.text, c.line), c.line
FROM message m, shell c
WHERE m.name = iif('policy' IN (SELECT source FROM way), 'other accounts', 'other accounts, ACL only') AND c.name = 'policy'
UNION ALL -- first of the notes: the finding may be closed already
SELECT 3, 'note', m.name, printf(m.text, c.line), c.line
FROM message m, input i, shell c WHERE m.name = 'account settings' AND c.name = m.name AND NOT i.account_settings_read
UNION ALL -- its short text is the other control's: see answer
SELECT 4, 'note', m.name, m.text, '' FROM message m, input i WHERE m.name = 'also' AND EXISTS (SELECT 1 FROM way w WHERE w.control <> i.control)
UNION ALL
SELECT 5, 'note', m.name, m.text, '' FROM message m, bucket b WHERE m.name = 'uploads' AND NOT b.block_public_acls
UNION ALL
SELECT 6, 'note', m.name, m.text, '' FROM message m, bucket b
WHERE m.name = 'policy saves' AND NOT b.block_public_policy AND 'policy' IN (SELECT source FROM way)
UNION ALL
SELECT 7, 'note', name, text, '' FROM message WHERE name = 'undo'
UNION ALL
SELECT 8, 'note', m.name, printf(m.text, i.captured_at, c.line), i.captured_at
FROM message m, input i, shell c WHERE m.name = 'stale' AND c.name = 'show';

-- The final rows, in order: the reason there is no fix, or the fix. command is
-- the command of a check, if it has one.
CREATE TEMP VIEW answer AS
SELECT kind, text, command FROM (
  SELECT 1 AS part, 0 AS n, 'no fix' AS kind, short AS text, '' AS command FROM no_fix
  UNION ALL SELECT 2, 0, 'details', text, '' FROM no_fix
  UNION ALL
  SELECT * FROM (
    SELECT 3, 0, 'problem', c.problem, '' FROM control_text c, input i WHERE c.control = i.control
    UNION ALL SELECT 4, 0, 'why', printf(c.why, s.sources), '' FROM control_text c, input i, source s WHERE c.control = i.control
    UNION ALL SELECT 5, rowid, 'closes', control, '' FROM control_text WHERE control IN (SELECT control FROM way)
    UNION ALL SELECT 6, 0, name, line, '' FROM shell WHERE name IN ('command', 'undo')
    UNION ALL
    SELECT 7, w.n * 100 + s.rowid, w.kind, iif(w.kind = 'note', printf(s.text, w.command), s.text), iif(w.kind = 'before', w.command, '')
    FROM warning w JOIN short s ON s.name = w.name
    UNION ALL
    SELECT 7, w.n * 100, w.kind, c.also, '' FROM warning w, control_text c, input i
    WHERE w.name = 'also' AND c.control <> i.control AND c.control IN (SELECT control FROM way)
    UNION ALL
    SELECT 8, 0, 'details', printf(m.text, c.could, b.name, b.region, s.ways) || char(10, 10) || (SELECT group_concat(text, char(10, 10) ORDER BY n) FROM warning), ''
    FROM message m, input i, control_text c, bucket b, source s WHERE m.name = 'summary' AND c.control = i.control)
  WHERE NOT EXISTS (SELECT 1 FROM no_fix))
ORDER BY part, n;
