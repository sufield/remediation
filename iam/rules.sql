-- The library's decisions, one view each, in the order they are made. They
-- read the snapshot (iam_*) and catalog.sql, and write nothing to either.
-- SQLite works a view out again at each use, so the four that later views use
-- most are saved in a saved_ table, once.

------------------------------------------------------------ the snapshot

-- Every user, role and group, in one shape.
CREATE TEMP VIEW identity AS
SELECT arn, 'user' AS kind, name, inline_policies, attached_policy_arns, "groups" AS member_of FROM iam_user
UNION ALL SELECT arn, 'role', name, inline_policies, attached_policy_arns, NULL FROM iam_role
UNION ALL SELECT arn, 'group', name, inline_policies, attached_policy_arns, NULL FROM iam_group;

-- The user or role to fix.
CREATE TEMP VIEW principal AS
SELECT i.* FROM input JOIN identity i ON i.arn = input.principal WHERE i.kind <> 'group';

-- The principal's groups, in the snapshot's order.
CREATE TEMP VIEW own_group AS
SELECT g.arn, g.name, g.attached_policy_arns, m.key AS n
FROM principal p, json_each(p.member_of) m JOIN iam_group g ON g.arn = m.value ->> 'Arn';

-- Who is in each group.
CREATE TEMP VIEW member AS
SELECT m.value ->> 'Arn' AS group_arn, u.arn FROM iam_user u, json_each(u."groups") m;

-------------------------------------------------------- the action to block

-- The grants, in transform's order. Its ' (NotAction)' label is dropped: it is not always there, so the statement decides.
CREATE TEMP VIEW granted AS
SELECT g.key AS n, g.value ->> 'policy' AS policy, g.value ->> 'statement' AS statement,
       replace(g.value ->> 'action', ' (NotAction)', '') AS action,
       g.value -> 'targets' AS targets
FROM input, json_each(input.grants) g
WHERE g.type = 'object'; -- no evidence is JSON null, which json_each gives one row for

-- The control's paths that the grants open: every action of the path is granted.
CREATE TEMP VIEW open_path AS
SELECT p.key AS n, p.value -> 'actions' AS actions
FROM input, json_each(input.paths) p
WHERE input.control IN (p.value ->> 'control', p.value ->> '$.also.control')
  AND NOT EXISTS (SELECT 1 FROM json_each(p.value, '$.actions') a
                  WHERE lower(a.value) NOT IN (SELECT lower(action) FROM granted));

-- The action to block on each open path: iam:PassRole if the path uses it, else its first.
CREATE TEMP VIEW blocked AS
SELECT min(n) AS n, action
FROM (SELECT n, coalesce((SELECT value FROM json_each(actions) WHERE lower(value) = 'iam:passrole'), actions ->> 0) AS action
      FROM open_path)
GROUP BY lower(action);

-- Each grant of a blocked action; editable: a policy we may change (not a trust or AWS-managed one).
CREATE TEMP VIEW blocked_grant AS
SELECT row_number() OVER (ORDER BY b.n, g.n) AS n, b.action, g.policy, g.statement, g.targets,
       g.policy GLOB 'trust:*' AS trust,
       NOT (g.policy GLOB 'trust:*' OR g.policy GLOB 'arn:aws:iam::aws:policy/*') AS editable
FROM blocked b JOIN granted g ON lower(g.action) = lower(b.action);
CREATE TEMP TABLE saved_blocked_grant AS SELECT * FROM blocked_grant;

--------------------------------------------- the statement that grants it

-- The documents we may change, under transform's names for them; owner is NULL for a managed policy.
CREATE TEMP VIEW document AS
SELECT arn AS policy, name, json(policy) AS doc, NULL AS owner_arn, NULL AS owner_kind, NULL AS owner
FROM iam_policy
WHERE policy IS NOT NULL AND arn IN (SELECT policy FROM saved_blocked_grant WHERE editable)
UNION ALL
SELECT 'inline:' || i.arn || ':' || (l.value ->> 'PolicyName'), l.value ->> 'PolicyName', l.value -> 'PolicyDocument', i.arn, i.kind, i.name
FROM identity i, json_each(i.inline_policies) l
WHERE 'inline:' || i.arn || ':' || (l.value ->> 'PolicyName') IN (SELECT policy FROM saved_blocked_grant WHERE editable);

-- Their statements; id is the Sid or, with none, # and the position, as transform names them.
CREATE TEMP VIEW statement AS
SELECT d.policy, s.key AS position, s.value AS body, coalesce(nullif(s.value ->> 'Sid', ''), '#' || s.key) AS id
FROM document d,
     json_each(iif(json_type(d.doc, '$.Statement') = 'object', json_array(d.doc -> 'Statement'), d.doc -> 'Statement')) s;

-- How each statement with the grant's id covers the action: by name, by a wildcard, or by an Allow whose NotAction doesn't list it.
CREATE TEMP VIEW candidate AS
SELECT g.n, g.policy, g.action, s.position,
       EXISTS (SELECT 1 FROM json_each(s.body, '$.Action') a WHERE lower(a.value) = lower(g.action)) AS named,
       EXISTS (SELECT 1 FROM json_each(s.body, '$.Action') a
               WHERE (a.value GLOB '*[*?]*' AND lower(g.action) GLOB lower(a.value))
                  -- GLOB reads [ ] as a set and IAM does not: count it as a match, so it leads to a deny
                  OR instr(a.value, '[') OR instr(a.value, ']')) AS wildcard,
       lower(s.body ->> 'Effect') = 'allow' AS allows,
       lower(s.body ->> 'Effect') = 'allow' AND json_type(s.body, '$.NotAction') IS NOT NULL
         AND NOT EXISTS (SELECT 1 FROM json_each(s.body, '$.NotAction') a
                         -- a pattern with [ or ] matches no action, since no action has one
                         WHERE lower(g.action) GLOB lower(a.value) AND NOT (instr(a.value, '[') OR instr(a.value, ']'))) AS not_action
FROM saved_blocked_grant g JOIN statement s ON s.policy = g.policy AND s.id = g.statement
WHERE g.editable;

-- The statement that grants it: the only one with the id or, if a Sid repeats, the only one that could.
CREATE TEMP VIEW source AS
SELECT * FROM (
  SELECT n, position, named, wildcard, could, count(*) OVER same_grant AS with_id, sum(could) OVER same_grant AS with_could
  FROM (SELECT *, allows AND (named OR wildcard OR not_action) AS could FROM candidate)
  WINDOW same_grant AS (PARTITION BY n))
WHERE with_id = 1 OR (with_could = 1 AND could);

----------------------------------------------------------- edit or deny

-- Edit the policy if it names the action and no wildcard in the statement would still grant it, else deny (NULL: no fix).
-- sts:AssumeRole is always denied, on the finding's roles only: an edit would take it away for every role.
-- A deny holds whichever statement grants it, so a NotAction in any of them is enough, even if a Sid repeats.
CREATE TEMP VIEW remedy AS
SELECT g.n, g.action, g.policy, g.targets, s.position,
       CASE WHEN g.trust THEN 'deny on roles'
            WHEN NOT g.editable OR s.wildcard OR g.n IN (SELECT n FROM candidate WHERE not_action) THEN 'deny'
            WHEN s.named THEN iif(lower(g.action) = 'sts:assumerole', 'deny', 'edit') END AS remedy
FROM saved_blocked_grant g LEFT JOIN source s ON s.n = g.n;
CREATE TEMP TABLE saved_remedy AS SELECT * FROM remedy;

-- What to deny each action on: sts:AssumeRole on the roles the finding is about, any other action on *. A grant
-- that names no role needs * too.
CREATE TEMP VIEW denied AS
WITH wanted AS (SELECT r.action, coalesce(t.value, '*') AS resource
                FROM saved_remedy r LEFT JOIN json_each(r.targets) t ON r.remedy = 'deny on roles' OR lower(r.action) = 'sts:assumerole'
                WHERE r.remedy IN ('deny', 'deny on roles'))
SELECT DISTINCT action, resource FROM wanted
WHERE resource = '*' OR action NOT IN (SELECT action FROM wanted WHERE resource = '*');

-- One Deny statement per action, and the same in words.
CREATE TEMP VIEW deny_statement AS
SELECT b.n,
       json_object('Action', b.action, 'Effect', 'Deny', 'Resource',
                   json(iif(count(*) = 1, json_quote(d.resource), json_group_array(d.resource ORDER BY d.resource)))) AS body,
       iif(d.resource = '*', b.action,
           printf((SELECT text FROM message WHERE name = 'deny on roles'), b.action,
                  group_concat(coalesce(i.kind || ' ' || i.name, d.resource), ', ' ORDER BY d.resource))) AS words
FROM blocked b JOIN denied d ON d.action = b.action LEFT JOIN identity i ON i.arn = d.resource
GROUP BY b.action;

-- The deny policy's name: remediation-<control>, then -2, -3 and so on while the principal already has one.
CREATE TEMP VIEW deny_name AS
WITH RECURSIVE taken AS (SELECT l.value ->> 'PolicyName' AS name FROM principal p, json_each(p.inline_policies) l),
  try(n, name) AS (
    SELECT 1, 'remediation-' || control FROM input
    UNION ALL
    SELECT n + 1, 'remediation-' || control || '-' || (n + 1) FROM try, input WHERE name IN (SELECT name FROM taken))
SELECT name FROM try ORDER BY n DESC LIMIT 1;

---------------------------------------------------- the edited document

-- The actions each statement loses; first: the first statement of the policy to lose it.
CREATE TEMP VIEW removed AS
SELECT policy, position, action, min(n) AS n,
       row_number() OVER (PARTITION BY policy, action ORDER BY position) = 1 AS first
FROM saved_remedy WHERE remedy = 'edit'
GROUP BY policy, position, action;

-- Each statement of an edited policy without those actions; one left with no action is dropped.
CREATE TEMP VIEW kept_statement AS
SELECT policy, position, iif(edited, json_set(body, '$.Action', json(actions)), body) AS body
FROM (SELECT s.policy, s.position, s.body,
             EXISTS (SELECT 1 FROM removed r WHERE r.policy = s.policy AND r.position = s.position) AS edited,
             (SELECT json_group_array(a.value ORDER BY a.key) FROM json_each(s.body, '$.Action') a
              WHERE lower(a.value) NOT IN (SELECT lower(r.action) FROM removed r
                                           WHERE r.policy = s.policy AND r.position = s.position)) AS actions
      FROM statement s
      WHERE s.policy IN (SELECT policy FROM removed))
WHERE NOT edited OR actions <> '[]';

-- The kept statements as one list, their keys in order.
CREATE TEMP VIEW kept_list AS
SELECT policy, json_group_array(json(body) ORDER BY position) AS statements
FROM (SELECT policy, position,
             (SELECT json_group_object(k.key, json(s.body -> k.key) ORDER BY k.key) FROM json_each(s.body) k) AS body
      FROM kept_statement s)
GROUP BY policy;

-- Each edited policy: its document before and after (NULL: nothing is left of it), and the actions it loses.
CREATE TEMP VIEW edited AS
SELECT d.policy, d.name, d.owner_arn, d.owner_kind, d.owner, d.doc AS before,
       iif(l.statements IS NULL, NULL,
           (SELECT json_group_object(k.key, json(iif(k.key = 'Statement', l.statements, d.doc -> k.key)) ORDER BY k.key)
            FROM json_each(d.doc) k)) AS after,
       (SELECT group_concat(r.action, ' and ' ORDER BY r.position, r.n) FROM removed r WHERE r.policy = d.policy AND r.first) AS actions,
       (SELECT min(g.n) FROM saved_blocked_grant g WHERE g.policy = d.policy AND g.editable) AS n
FROM document d LEFT JOIN kept_list l ON l.policy = d.policy
WHERE d.policy IN (SELECT policy FROM removed);
CREATE TEMP TABLE saved_edited AS SELECT * FROM edited;

------------------------------------------- detach, delete or new version

-- Where to detach a managed policy that has nothing left: the principal, then each of its groups that has it.
CREATE TEMP VIEW detach AS
SELECT e.policy, e.name AS policy_name, e.n, -1 AS sub, p.kind, p.name, NULL AS group_arn
FROM saved_edited e, principal p
WHERE e.owner IS NULL AND e.after IS NULL AND e.policy IN (SELECT value FROM json_each(p.attached_policy_arns))
UNION ALL
SELECT e.policy, e.name, e.n, g.n, 'group', g.name, g.arn
FROM saved_edited e, own_group g
WHERE e.owner IS NULL AND e.after IS NULL AND e.policy IN (SELECT value FROM json_each(g.attached_policy_arns));

-- The versions of each policy that gets a new one; age 1 is the oldest that is not the default.
CREATE TEMP VIEW version AS
SELECT policy_arn AS policy, version_id, is_default, count(*) OVER (PARTITION BY policy_arn) AS versions,
       row_number() OVER (PARTITION BY policy_arn ORDER BY is_default, CAST(ltrim(version_id, 'v') AS INTEGER)) AS age
FROM iam_policy_version
WHERE policy_arn IN (SELECT policy FROM saved_edited WHERE owner IS NULL AND after IS NOT NULL);

-- The version to delete first: IAM keeps at most 5.
CREATE TEMP VIEW spare_version AS
SELECT policy, version_id FROM version WHERE versions >= 5 AND age = 1 AND NOT is_default;

-- Every step of the fix, in order of (n, sub): the deny, then each edited policy. The lists fill step_text's %s.
CREATE TEMP VIEW step AS
SELECT 0 AS n, 0 AS sub, 'deny' AS step, p.kind, json_array(p.name, d.name, s.doc) AS command, json_array(p.name, d.name) AS undo,
       NULL AS show, json_array(s.words) AS change
FROM principal p, deny_name d,
     (SELECT json_object('Statement', json_group_array(json(body) ORDER BY n), 'Version', '2012-10-17') AS doc,
             group_concat(words, ' and ' ORDER BY n) AS words, count(*) AS actions FROM deny_statement) s
WHERE s.actions > 0
UNION ALL
SELECT n + 1, 0, 'edit inline', owner_kind, json_array(owner, name, after), json_array(owner, name, before),
       json_array(owner, name), json_array(actions, name, owner)
FROM saved_edited WHERE owner IS NOT NULL AND after IS NOT NULL
UNION ALL
SELECT n + 1, 0, 'delete inline', owner_kind, json_array(owner, name), json_array(owner, name, before),
       json_array(owner, name), json_array(name, owner)
FROM saved_edited WHERE owner IS NOT NULL AND after IS NULL
UNION ALL
SELECT n + 1, sub, 'detach', kind, json_array(name, policy), json_array(name, policy), NULL, json_array(policy_name, name)
FROM detach
UNION ALL
SELECT e.n + 1, 0, 'delete version', '', json_array(e.policy, s.version_id), NULL, json_array(e.policy, s.version_id), NULL
FROM saved_edited e JOIN spare_version s ON s.policy = e.policy
UNION ALL
SELECT e.n + 1, 1, 'new version', '', json_array(e.policy, e.after), json_array(e.policy, v.version_id),
       json_array(e.policy), json_array(e.actions, e.name)
FROM saved_edited e JOIN version v ON v.policy = e.policy AND v.is_default;
CREATE TEMP TABLE saved_step AS SELECT * FROM step;

-------------------------------------------------------- the shell commands

-- Every command line, each word quoted for bash and zsh here and nowhere else.
CREATE TEMP VIEW shell AS
SELECT n, sub, use, printf(template, words ->> 0, words ->> 1, words ->> 2) AS line
FROM (SELECT n, sub, use, template,
             -- bare if it has only characters the shell leaves alone, else in single quotes, with ' written as '\''
             (SELECT json_group_array(iif(w.value <> '' AND w.value NOT GLOB '*[^a-zA-Z0-9_+=,.@:/-]*', w.value,
                                          '''' || replace(w.value, '''', '''\''''') || '''') ORDER BY w.key)
              FROM json_each(args) w) AS words
      FROM (SELECT s.n, s.sub, 'command' AS use, t.command AS template, s.command AS args FROM saved_step s JOIN step_text t USING (step, kind)
            UNION ALL SELECT s.n, s.sub, 'undo', t.undo, s.undo FROM saved_step s JOIN step_text t USING (step, kind) WHERE s.undo IS NOT NULL
            UNION ALL SELECT s.n, s.sub, 'show', t.show, s.show FROM saved_step s JOIN step_text t USING (step, kind) WHERE s.show IS NOT NULL));

------------------------------------------------------ who else is affected

-- Everyone who has an edited managed policy, and the group they have it through (NULL: directly).
CREATE TEMP VIEW holder AS
SELECT e.policy, i.arn, iif(i.kind = 'group', i.arn, NULL) AS through
FROM saved_edited e, identity i
WHERE e.owner IS NULL AND e.policy IN (SELECT value FROM json_each(i.attached_policy_arns))
UNION
SELECT e.policy, m.arn, g.arn
FROM saved_edited e, iam_group g JOIN member m ON m.group_arn = g.arn
WHERE e.owner IS NULL AND e.policy IN (SELECT value FROM json_each(g.attached_policy_arns));

-- Whose access changes too: holders of a policy with a new version, and groups edited or detached from, with their members.
CREATE TEMP VIEW affected AS
WITH changed_group AS (SELECT owner_arn AS arn FROM saved_edited WHERE owner_kind = 'group'
                       UNION SELECT group_arn FROM detach WHERE group_arn IS NOT NULL)
SELECT arn FROM (SELECT h.arn FROM holder h JOIN saved_edited e ON e.policy = h.policy AND e.after IS NOT NULL
                 UNION SELECT arn FROM changed_group
                 UNION SELECT m.arn FROM member m JOIN changed_group c ON c.arn = m.group_arn)
WHERE arn <> (SELECT principal FROM input);

-- Who keeps a policy this fix detaches: its holders, except through the principal's own groups.
CREATE TEMP VIEW keeps AS
SELECT e.policy, e.name AS policy_name, e.n, i.arn, i.kind || ' ' || i.name AS who
FROM saved_edited e JOIN identity i
WHERE e.owner IS NULL AND e.after IS NULL AND i.arn <> (SELECT principal FROM input)
  AND i.arn IN (SELECT h.arn FROM holder h WHERE h.policy = e.policy
                AND (h.through IS NULL OR h.through NOT IN (SELECT arn FROM own_group)));

--------------------------------------------------- summary and warnings

-- What the principal could do, and what the fix changes.
CREATE TEMP VIEW summary AS
SELECT printf(m.text, iif(p.kind = 'user', 'User', 'Role'), p.name,
              coalesce(iif(p.kind = 'role', c.role_could, NULL), c.could, (SELECT text FROM message WHERE name = 'could, no text')), s.changes) AS text
FROM message m, principal p, input i LEFT JOIN control_text c ON c.control = i.control,
     (SELECT iif(count(*) = 1 AND min(step) IN ('detach', 'delete inline'),
                 printf((SELECT text FROM message WHERE name = 'only policy'), min(words)),
                 group_concat(words, ', and ' ORDER BY n, sub)) AS changes
      FROM (SELECT s.n, s.sub, s.step, printf(t.change, s.change ->> 0, s.change ->> 1, s.change ->> 2) AS words
            FROM saved_step s JOIN step_text t USING (step, kind) WHERE s.change IS NOT NULL)) s
WHERE m.name = 'summary';

-- What to know, in order of (n, sub): a check to do before running, or a note.
-- text is the full text; args fill the %s of the short one.
CREATE TEMP VIEW warning AS
SELECT -1 AS n, 0 AS sub, 'before' AS kind, m.name, printf(m.text, p.arn) AS text, json_array(p.kind) AS args, '' AS command
FROM message m, principal p WHERE m.name = 'pass role' AND EXISTS (SELECT 1 FROM blocked WHERE lower(action) = 'iam:passrole')
UNION ALL
SELECT 0, min(r.n), 'before', m.name, printf(m.text, p.arn, (SELECT group_concat(value, ', ' ORDER BY key) FROM json_each(r.targets))),
       json_array(p.kind, (SELECT group_concat(replace(value, rtrim(value, replace(value, '/', '')), ''), ', ' ORDER BY key) -- after the last /: the name alone
                           FROM json_each(r.targets))), ''
FROM message m, principal p, saved_remedy r WHERE m.name = 'assume role' AND r.remedy = 'deny on roles' GROUP BY r.targets
UNION ALL
SELECT e.n + 1, 0, 'before', m.name, printf(m.text, e.policy, s.version_id), json_array(s.version_id, e.name), c.line
FROM message m, saved_edited e JOIN spare_version s ON s.policy = e.policy JOIN shell c ON c.n = e.n + 1 AND c.sub = 0 AND c.use = 'show'
WHERE m.name = 'five versions'
UNION ALL
SELECT e.n + 1, 1, 'before', m.name, printf(m.text, v.version_id, e.policy, i.captured_at, c.line), json_array(e.name, v.version_id), c.line
FROM message m, input i, saved_edited e JOIN version v ON v.policy = e.policy AND v.is_default JOIN shell c ON c.n = e.n + 1 AND c.sub = 1 AND c.use = 'show'
WHERE m.name = 'stale version'
UNION ALL
SELECT e.n + 1, 1, 'before', m.name, printf(m.text, e.name, e.owner_kind, e.owner, i.captured_at, c.line), json_array(e.name, e.owner_kind, e.owner), c.line
FROM message m, input i, saved_edited e JOIN shell c ON c.n = e.n + 1 AND c.use = 'show'
WHERE m.name = 'stale inline' AND e.owner IS NOT NULL
UNION ALL
SELECT k.n + 1, 1, 'note', m.name, printf(m.text, k.policy_name, group_concat(k.who, ', ' ORDER BY k.arn)), '[]', ''
FROM message m, keeps k WHERE m.name = 'stays attached' GROUP BY k.policy
UNION ALL
SELECT 1e9, 0, 'before', m.name, printf(m.text, a.others), json_array(a.others), ''
FROM message m, (SELECT count(*) AS others FROM affected) a WHERE a.others > 0 AND m.name = iif(a.others = 1, 'affects one', 'affects many');

------------------------------------------------------- why there is no fix

-- Every reason not to answer, the first to report first: what was asked, then each grant, then each edited policy.
CREATE TEMP VIEW problem AS
SELECT stage, n, message, printf(m.text, a, b, c, d, e) AS text
FROM (
  SELECT 1 AS stage, 0 AS n,
         iif(EXISTS (SELECT 1 FROM json_each(input.paths) p WHERE input.control IN (p.value ->> 'control', p.value ->> '$.also.control')),
             'no grants', 'unknown control') AS message, control AS a, NULL AS b, NULL AS c, NULL AS d, NULL AS e
  FROM input WHERE NOT EXISTS (SELECT 1 FROM granted)
  UNION ALL
  SELECT 2, 0, 'no path', control, NULL, NULL, NULL, NULL FROM input WHERE NOT EXISTS (SELECT 1 FROM blocked)
  UNION ALL
  SELECT 3, 0, CASE WHEN principal NOT GLOB '*:*:iam:*:*:*' THEN 'not an ARN'
                    WHEN principal NOT GLOB '*:*:iam:*:*:user/*' AND principal NOT GLOB '*:*:iam:*:*:role/*' THEN 'wrong kind'
                    ELSE 'no principal' END, principal, NULL, NULL, NULL, NULL
  FROM input WHERE NOT EXISTS (SELECT 1 FROM principal)
  UNION ALL
  SELECT 4, n, 'no role', policy, NULL, NULL, NULL, NULL
  FROM saved_blocked_grant WHERE trust AND coalesce(json_array_length(targets), 0) = 0
  UNION ALL
  SELECT 4, n, 'no policy', policy, NULL, NULL, NULL, NULL
  FROM saved_blocked_grant WHERE editable AND policy NOT IN (SELECT policy FROM document)
  UNION ALL
  SELECT 4, g.n, iif(g.statement GLOB '#*', 'no statement', 'unclear statement'), g.policy,
         iif(g.statement GLOB '#*', g.statement, count(c.n)), g.statement,
         coalesce(sum(c.allows AND (c.named OR c.wildcard OR c.not_action)), 0), g.action
  FROM saved_blocked_grant g LEFT JOIN candidate c ON c.n = g.n
  WHERE g.editable AND g.policy IN (SELECT policy FROM document) AND g.n NOT IN (SELECT n FROM source)
    AND g.n NOT IN (SELECT n FROM candidate WHERE not_action)
  GROUP BY g.n
  UNION ALL
  SELECT 4, r.n, 'not granted', g.statement, r.policy, r.action, NULL, NULL
  FROM saved_remedy r JOIN saved_blocked_grant g ON g.n = r.n WHERE r.remedy IS NULL AND r.position IS NOT NULL
  UNION ALL
  SELECT 5, n, 'no default', policy, NULL, NULL, NULL, NULL
  FROM saved_edited WHERE owner IS NULL AND after IS NOT NULL AND policy NOT IN (SELECT policy FROM version WHERE is_default)
  UNION ALL
  SELECT 5, e.n, 'not attached', e.policy, i.principal, NULL, NULL, NULL
  FROM saved_edited e, input i WHERE e.owner IS NULL AND e.after IS NULL AND e.policy NOT IN (SELECT policy FROM detach)
  UNION ALL
  SELECT 6, 0, 'no command', NULL, NULL, NULL, NULL, NULL WHERE NOT EXISTS (SELECT 1 FROM saved_step)
) JOIN message m ON m.name = message;

------------------------------------------------------------- the answer

-- The final rows, in order: one reason there is no fix ('error': the grants
-- themselves are wrong), or the fix. command is the command of a check, if it has one.
CREATE TEMP VIEW answer AS
WITH reason AS MATERIALIZED (SELECT message, text FROM problem ORDER BY stage, n LIMIT 1),
  known AS MATERIALIZED (SELECT * FROM warning)
SELECT kind, text, command FROM (
  SELECT 1 AS part, 0 AS n, 0 AS sub, 'error' AS kind, text, '' AS command FROM reason WHERE message = 'not an ARN'
  UNION ALL SELECT 1, 0, 0, 'no fix', s.text, '' FROM reason r JOIN short s ON s.name = r.message
  UNION ALL SELECT 2, 0, 0, 'details', text, '' FROM reason
  UNION ALL
  SELECT * FROM (
    SELECT 3, 0, 0, 'problem', printf(coalesce(iif(p.kind = 'role', c.role_problem, NULL), c.problem, (SELECT text FROM short WHERE name = 'problem, no text')), p.kind), ''
    FROM principal p, input i LEFT JOIN control_text c ON c.control = i.control
    UNION ALL
    SELECT 4, 0, 0, 'why', coalesce(iif(p.kind = 'role', c.role_why, NULL), c.why, (SELECT text FROM short WHERE name = 'why, no text')), ''
    FROM principal p, input i LEFT JOIN control_text c ON c.control = i.control
    UNION ALL SELECT 5, n, sub, 'command', line, '' FROM shell WHERE use = 'command'
    UNION ALL SELECT 6, -n, -sub, 'undo', line, '' FROM shell WHERE use = 'undo' -- the last step is undone first
    UNION ALL SELECT 7, row_number() OVER (ORDER BY arn), 0, 'affects', arn, '' FROM affected
    UNION ALL
    SELECT 8, min(n), min(sub), kind, text, command -- a note that holds for two policies is given once
    FROM (SELECT w.n, w.sub, w.kind, printf(s.text, w.args ->> 0, w.args ->> 1, w.args ->> 2) AS text, w.command
          FROM known w JOIN short s ON s.name = w.name)
    GROUP BY kind, text, command
    UNION ALL
    SELECT 9, s.rowid, 0, 'note', printf(s.text, iif(s.name = 'captured', i.captured_at, p.kind)), ''
    FROM short s, input i, principal p WHERE s.name IN ('captured', 'changed since')
    UNION ALL
    SELECT 10, 0, 0, 'details', summary.text || coalesce(char(10, 10) || (SELECT group_concat(text, char(10, 10) ORDER BY n, sub) FROM known), ''), '' FROM summary)
  WHERE NOT EXISTS (SELECT 1 FROM reason))
ORDER BY part, n, sub;
