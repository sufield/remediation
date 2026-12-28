-- The library's decisions, one view each, in the order they are made. They
-- read the snapshot (lambda_function) and catalog.sql, and write nothing to
-- either. Which URLs there are, and who gets in, is transform's answer: nothing
-- here opens a policy. transform has already refused a snapshot with an unknown
-- AuthType, or with a function or an alias stored twice.

-- The function to fix.
CREATE TEMP VIEW function AS
SELECT f.* FROM input i JOIN lambda_function f ON f.arn = i.function;

-- Every URL of the function, its own first. qualifier is the alias, '' for the function itself.
CREATE TEMP VIEW url AS
SELECT u.key AS n, u.value ->> 'Qualifier' AS qualifier, u.value ->> 'AuthType' AS auth_type, u.value ->> 'Access' AS access
FROM input i, json_each(i.urls) u;

-- The URLs to fix, and nothing else: one with AWS_IAM is never touched.
CREATE TEMP VIEW open_url AS
SELECT u.n, u.qualifier, a.rank FROM url u LEFT JOIN access_text a ON a.access = u.access WHERE u.auth_type = 'NONE';

-- Why there is no fix, the first reason that holds; no row if there is a fix.
CREATE TEMP VIEW no_fix AS
SELECT s.text AS short, printf(m.text, iif(r.name = 'unknown control', r.control, r.function)) AS text
FROM (SELECT i.control, i.function,
             CASE WHEN i.control NOT IN (SELECT control FROM control_text) THEN 'unknown control'
                  WHEN NOT EXISTS (SELECT 1 FROM function) THEN 'not in snapshot'
                  WHEN NOT EXISTS (SELECT 1 FROM open_url) THEN 'no open URL' END AS name
      FROM input i) r
JOIN message m ON m.name = r.name JOIN short s ON s.name = r.name;

-- Every command line for each URL to fix, each word quoted for bash and zsh here and nowhere else.
CREATE TEMP VIEW shell AS
SELECT t.name, w.n, w.qualifier, printf(t.template, words ->> 0, words ->> 1, iif(w.qualifier = '', '', ' --qualifier ' || (words ->> 2))) AS line
FROM command_text t,
     -- bare if it has only characters the shell leaves alone, else in single quotes, with ' written as '\''
     (SELECT l.n, l.qualifier, (SELECT json_group_array(iif(v.value <> '' AND v.value NOT GLOB '*[^a-zA-Z0-9_+=,.@:/-]*', v.value,
                                                            '''' || replace(v.value, '''', '''\''''') || '''') ORDER BY v.key)
                                FROM json_each(l.list) v) AS words
      FROM (SELECT u.n, u.qualifier, json_array(f.region, f.name, u.qualifier) AS list FROM open_url u, function f) l) w;

-- What Details says of every URL, those with AWS_IAM included.
CREATE TEMP VIEW each_url AS
SELECT group_concat(printf(m.text, u.qualifier) || iif(u.auth_type = 'NONE', ': ' || a.one, ' already has AWS_IAM, so this fix leaves it alone') || '.', ' ' ORDER BY u.n) AS text
FROM url u JOIN message m ON m.name = iif(u.qualifier = '', 'one URL', 'one URL, alias') LEFT JOIN access_text a ON a.access = u.access;

-- What to know, in order of n: a check to do before running, or a note.
-- fill is what fills the %s in its short text.
CREATE TEMP VIEW warning AS
SELECT 1 AS n, 'before' AS kind, name, text,
       (SELECT iif(count(*) = 1, 'this URL', printf('one of these %d URLs', count(*))) FROM open_url) AS fill
FROM message WHERE name = 'callers'
UNION ALL
SELECT 2, 'note', name, text, '' FROM message WHERE name = 'signing'
UNION ALL -- the commands are notes of their own: see answer
SELECT 3, 'note', m.name, printf(m.text, (SELECT group_concat('`' || line || '`', ', ' ORDER BY n) FROM shell WHERE name = 'policy')), ''
FROM message m WHERE m.name = 'policy'
UNION ALL
SELECT 4, 'note', name, text, '' FROM message WHERE name = iif((SELECT min(rank) FROM open_url) = 1, 'undo, open', 'undo')
UNION ALL
SELECT 5, 'note', m.name, printf(m.text, i.captured_at, (SELECT group_concat('`' || line || '`', ', ' ORDER BY n) FROM shell WHERE name = 'show')), i.captured_at
FROM message m, input i WHERE m.name = 'stale';

-- The final rows, in order: the reason there is no fix, or the fix.
CREATE TEMP VIEW answer AS
SELECT kind, text FROM (
  SELECT 1 AS part, 0 AS n, 0 AS m, 'no fix' AS kind, short AS text FROM no_fix
  UNION ALL SELECT 2, 0, 0, 'details', text FROM no_fix
  UNION ALL
  SELECT * FROM (
    SELECT 3, 0, 0, 'problem', c.problem FROM control_text c, input i WHERE c.control = i.control
    UNION ALL SELECT 4, 0, 0, 'why', (SELECT why FROM access_text WHERE rank = (SELECT min(rank) FROM open_url))
    UNION ALL SELECT 5, n, 0, name, line FROM shell WHERE name IN ('command', 'undo')
    UNION ALL
    SELECT 6, w.n, s.rowid, w.kind, printf(s.text, w.fill) FROM warning w JOIN short s ON s.name = w.name
    UNION ALL -- right after the notes on the policy
    SELECT 6, w.n, 1000 + c.n, w.kind, iif(c.qualifier = '', printf(s.text, c.line), printf(s.text, c.qualifier, c.line))
    FROM warning w, shell c JOIN short s ON s.name = iif(c.qualifier = '', 'see policy', 'see policy, alias')
    WHERE w.name = 'policy' AND c.name = 'policy'
    UNION ALL
    SELECT 7, 0, 0, 'details', printf(m.text, f.name, f.region, e.text) || char(10, 10) || (SELECT group_concat(text, char(10, 10) ORDER BY n) FROM warning)
    FROM message m, function f, each_url e WHERE m.name = 'summary')
  WHERE NOT EXISTS (SELECT 1 FROM no_fix))
ORDER BY part, n, m;
