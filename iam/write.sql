-- Turns the plan (plan.sql) into commands, checks and words, with the text and
-- templates of catalog.sql. It reads those and the finding, nothing else.

-- The user or role to fix.
CREATE TEMP VIEW subject AS SELECT w.* FROM finding f JOIN who w ON w.arn = f.principal;

-- Every command line, each word quoted for bash and zsh here and nowhere else.
CREATE TEMP VIEW shell AS
SELECT n, sub, use, printf(template, words ->> 0, words ->> 1, words ->> 2) AS line
FROM (SELECT n, sub, use, template,
             -- bare if it has only characters the shell leaves alone, else in single quotes, with ' written as '\''
             (SELECT json_group_array(iif(w.value <> '' AND w.value NOT GLOB '*[^a-zA-Z0-9_+=,.@:/-]*', w.value,
                                          '''' || replace(w.value, '''', '''\''''') || '''') ORDER BY w.key)
              FROM json_each(args) w) AS words
      FROM (SELECT n, sub, 'command' AS use, replace(t.command, '{kind}', kind) AS template, s.command AS args FROM step s JOIN step_text t USING (step)
            UNION ALL SELECT n, sub, 'undo', replace(t.undo, '{kind}', kind), s.undo FROM step s JOIN step_text t USING (step) WHERE s.undo IS NOT NULL
            UNION ALL SELECT n, sub, 'show', replace(t.show, '{kind}', kind), s.show FROM step s JOIN step_text t USING (step) WHERE s.show IS NOT NULL));

-- What each step changes, in words.
CREATE TEMP VIEW change AS
SELECT n, sub, step, printf(template, words ->> 0, words ->> 1, words ->> 2) AS words
FROM (SELECT s.n, s.sub, s.step, t.change || iif(s.kind = 'group', t.of_group, '') AS template,
             (SELECT json_group_array(iif(c.type = 'array', (
                       SELECT group_concat(iif(a.type = 'array', printf((SELECT text FROM message WHERE name = 'deny on roles'), a.value ->> 0,
                                                                        (SELECT group_concat(coalesce(w.kind || ' ' || w.name, r.value), ', ' ORDER BY r.key)
                                                                         FROM json_each(a.value, '$[1]') r LEFT JOIN who w ON w.arn = r.value)),
                                               a.value), ' and ' ORDER BY a.key)
                       FROM json_each(c.value) a), c.value) ORDER BY c.key)
              FROM json_each(s.change) c) AS words
      FROM step s JOIN step_text t USING (step) WHERE s.change IS NOT NULL);

-- What the principal could do, and what the fix changes.
CREATE TEMP VIEW summary AS
SELECT printf(m.text, iif(p.kind = 'user', 'User', 'Role'), p.name,
              coalesce(iif(p.kind = 'role', c.role_could, NULL), c.could, (SELECT text FROM message WHERE name = 'could, no text')), s.changes) AS text
FROM message m, subject p, finding f LEFT JOIN control_text c ON c.control = f.control,
     (SELECT iif(count(*) = 1 AND min(step) IN ('detach', 'delete inline'),
                 printf((SELECT text FROM message WHERE name = 'only policy'), min(words)),
                 group_concat(words, ', and ' ORDER BY n, sub)) AS changes
      FROM change) s
WHERE m.name = 'summary';

-- Each check and note, in full and short, with the command that shows what is there now. After its own arguments, the
-- full text may take the time of the snapshot and that command.
CREATE TEMP VIEW remark_text AS
SELECT n, sub, use, command,
       printf(text, words ->> 0, words ->> 1, words ->> 2, words ->> 3, words ->> 4) AS text,
       printf(short_text, short_words ->> 0, short_words ->> 1, short_words ->> 2) AS short_text
FROM (SELECT r.n, r.sub, r.use, coalesce(c.line, '') AS command, m.text, s.text AS short_text,
             (SELECT json_group_array(iif(a.type = 'array', (
                       SELECT group_concat(iif(r.name = 'stays attached', w.kind || ' ' || w.name, w.arn), ', ' ORDER BY e.key)
                       FROM json_each(a.value) e JOIN who w ON w.arn = e.value), a.value) ORDER BY a.key)
              FROM json_each(json_insert(r.args, '$[#]', f.captured_at, '$[#]', c.line)) a) AS words,
             (SELECT json_group_array(iif(a.type = 'array', (
                       SELECT group_concat(w.name, ', ' ORDER BY e.key) FROM json_each(a.value) e JOIN who w ON w.arn = e.value), a.value) ORDER BY a.key)
              FROM json_each(r.short_args) a) AS short_words
      FROM finding f, remark r JOIN message m ON m.name = r.name JOIN short s ON s.name = r.name
           LEFT JOIN shell c ON c.n = r.n AND c.sub = r.sub AND c.use = 'show');

-- The final rows, in order: why there is no fix ('error': the finding itself
-- is wrong), or the fix. command is the command of a check, if it has one.
CREATE TEMP VIEW answer AS
WITH reason AS MATERIALIZED (SELECT r.name, printf(m.text, r.args ->> 0, r.args ->> 1, r.args ->> 2, r.args ->> 3, r.args ->> 4, r.args ->> 5) AS text, r.args ->> 0 AS first FROM no_fix r JOIN message m USING (name)),
  known AS MATERIALIZED (SELECT * FROM remark_text)
SELECT kind, text, command FROM (
  SELECT 1 AS part, 0 AS n, 0 AS sub, 'error' AS kind, text, '' AS command FROM reason WHERE name = 'not an ARN'
  UNION ALL SELECT 1, 0, 0, 'no fix', printf(s.text, r.first), '' FROM reason r JOIN short s USING (name)
  UNION ALL SELECT 2, 0, 0, 'details', text, '' FROM reason
  UNION ALL
  SELECT * FROM (
    SELECT 3, 0, 0, 'problem', printf(coalesce(iif(p.kind = 'role', c.role_problem, NULL), c.problem, (SELECT text FROM short WHERE name = 'problem, no text')), p.kind), ''
    FROM subject p, finding f LEFT JOIN control_text c ON c.control = f.control
    UNION ALL
    SELECT 4, 0, 0, 'why', coalesce(iif(p.kind = 'role', c.role_why, NULL), c.why, (SELECT text FROM short WHERE name = 'why, no text')), ''
    FROM subject p, finding f LEFT JOIN control_text c ON c.control = f.control
    UNION ALL SELECT 5, n, sub, 'command', line, '' FROM shell WHERE use = 'command'
    UNION ALL SELECT 6, -n, -sub, 'undo', line, '' FROM shell WHERE use = 'undo' -- the last step is undone first
    UNION ALL SELECT 7, row_number() OVER (ORDER BY arn), 0, 'affects', arn, '' FROM who WHERE affected
    UNION ALL
    SELECT 8, min(n), min(sub), use, short_text, command FROM known GROUP BY use, short_text, command -- a note that holds for two policies is given once
    UNION ALL
    SELECT 9, s.rowid, 0, 'note', printf(s.text, iif(s.name = 'captured', f.captured_at, p.kind)), ''
    FROM short s, finding f, subject p WHERE s.name IN ('captured', 'changed since')
    UNION ALL
    SELECT 10, 0, 0, 'details', summary.text
             || coalesce((SELECT char(10, 10) || printf(m.text, p.kind, p.kind) FROM message m, subject p
                          WHERE m.name = 'run by another' AND EXISTS (SELECT 1 FROM step WHERE step = 'deny')), '')
             || coalesce(char(10, 10) || (SELECT group_concat(text, char(10, 10) ORDER BY n, sub) FROM known), ''), '' FROM summary)
  WHERE NOT EXISTS (SELECT 1 FROM reason))
ORDER BY part, n, sub;
