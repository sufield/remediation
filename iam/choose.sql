-- Chooses the change to make: edit, detach or deny. Reads the snapshot (iam_*)
-- and what transform says about the finding (finding, evidence, path), and
-- fills the tables of plan.sql. It has no wording and no commands, and takes
-- transform's word for which statement opened the path, and how.
-- SQLite works a view out again at each use, so the two that later views use
-- most are saved as tables.

------------------------------------------------------------ the snapshot

-- Every user, role and group, in one shape.
CREATE TEMP VIEW identity AS
SELECT arn, 'user' AS kind, name, inline_policies, attached_policy_arns, "groups" AS member_of FROM iam_user
UNION ALL SELECT arn, 'role', name, inline_policies, attached_policy_arns, NULL FROM iam_role
UNION ALL SELECT arn, 'group', name, inline_policies, attached_policy_arns, NULL FROM iam_group;

-- The user or role to fix.
CREATE TEMP VIEW principal AS
SELECT i.* FROM finding f JOIN identity i ON i.arn = f.principal WHERE i.kind <> 'group';

-- The principal's groups, in the snapshot's order.
CREATE TEMP VIEW own_group AS
SELECT g.arn, g.name, g.attached_policy_arns, m.key AS n
FROM principal p, json_each(p.member_of) m JOIN iam_group g ON g.arn = m.value ->> 'Arn';

-- Who is in each group.
CREATE TEMP VIEW member AS
SELECT m.value ->> 'Arn' AS group_arn, u.arn FROM iam_user u, json_each(u."groups") m;

-------------------------------------------------------- the action to block

-- The grants, in transform's order. A label may follow the action's name: Match says the same, so it is dropped.
CREATE TEMP VIEW granted AS
SELECT n, body ->> 'policy' AS policy, body ->> 'position' AS position, body ->> 'match' AS match,
       substr(body ->> 'action', 1, instr((body ->> 'action') || ' ', ' ') - 1) AS action,
       body -> 'targets' AS targets, body ->> 'document' AS document
FROM evidence;

-- The control's paths that the grants open: every action of the path is granted.
CREATE TEMP VIEW open_path AS
SELECT p.n, p.body -> 'actions' AS actions
FROM finding f JOIN path p ON f.control IN (p.body ->> 'control', p.body ->> '$.also.control')
WHERE NOT EXISTS (SELECT 1 FROM json_each(p.body, '$.actions') a
                  WHERE lower(a.value) NOT IN (SELECT lower(action) FROM granted));

-- The action to block on each open path: iam:PassRole if the path uses it, else its first.
CREATE TEMP VIEW blocked AS
SELECT min(n) AS n, action
FROM (SELECT n, coalesce((SELECT value FROM json_each(actions) WHERE lower(value) = 'iam:passrole'), actions ->> 0) AS action
      FROM open_path)
GROUP BY lower(action);

----------------------------------------------------------- edit or deny

-- Each grant of a blocked action, and whether to edit its policy or deny the action. Edit a policy that names the action,
-- unless it is a trust or AWS-managed one. sts:AssumeRole is always denied: an edit would take it away for every role.
CREATE TEMP TABLE chosen AS
SELECT row_number() OVER (ORDER BY b.n, g.n) AS n, b.action, g.policy, g.position, g.targets, g.document,
       g.policy GLOB 'trust:*' AS trust, lower(b.action) = 'sts:assumerole' AS assume,
       g.match = 'named' AND lower(b.action) <> 'sts:assumerole'
         AND NOT (g.policy GLOB 'trust:*' OR g.policy GLOB 'arn:*:iam::aws:policy/*') AS edit
FROM blocked b JOIN granted g ON lower(g.action) = lower(b.action);

-- What to deny each action on: sts:AssumeRole on the roles the finding is about, any other action on *. A grant
-- that names no role needs * too.
CREATE TEMP VIEW denied AS
WITH wanted AS (SELECT c.action, coalesce(t.value, '*') AS resource
                FROM chosen c LEFT JOIN json_each(c.targets) t ON c.assume
                WHERE NOT c.edit)
SELECT DISTINCT action, resource FROM wanted
WHERE resource = '*' OR action NOT IN (SELECT action FROM wanted WHERE resource = '*');

-- One Deny statement per action, and what step.change says of it.
CREATE TEMP VIEW deny_statement AS
SELECT b.n,
       json_object('Action', b.action, 'Effect', 'Deny', 'Resource',
                   json(iif(count(*) = 1, json_quote(d.resource), json_group_array(d.resource ORDER BY d.resource)))) AS body,
       iif(d.resource = '*', json_quote(b.action), json_array(b.action, json_group_array(d.resource ORDER BY d.resource))) AS change
FROM blocked b JOIN denied d ON d.action = b.action
GROUP BY b.action;

-- The statement that keeps the principal from removing the new policy: only these two actions on it can. One that is
-- already denied on * isn't repeated.
CREATE TEMP VIEW protect_statement AS
SELECT json_object('Action', json(iif(count(*) = 1, json_quote(action), json_group_array(action ORDER BY action))), 'Effect', 'Deny', 'Resource', arn) AS body
FROM (SELECT p.arn, 'iam:' || v.value || iif(p.kind = 'user', 'User', 'Role') || 'Policy' AS action FROM principal p, json_each('["Delete","Put"]') v)
WHERE action NOT IN (SELECT action FROM denied WHERE resource = '*')
GROUP BY arn;

-- The deny policy's name: remediation-<control>, then -2, -3 and so on while the principal already has one.
CREATE TEMP VIEW deny_name AS
WITH RECURSIVE taken AS (SELECT l.value ->> 'PolicyName' AS name FROM principal p, json_each(p.inline_policies) l),
  try(n, name) AS (
    SELECT 1, 'remediation-' || control FROM finding
    UNION ALL
    SELECT n + 1, 'remediation-' || control || '-' || (n + 1) FROM try, finding WHERE name IN (SELECT name FROM taken))
SELECT name FROM try ORDER BY n DESC LIMIT 1;

---------------------------------------------------- the edited document

-- The documents to edit; owner is NULL for a managed policy.
CREATE TEMP VIEW document AS
WITH given AS (SELECT DISTINCT policy, json(document) AS doc FROM chosen WHERE edit)
SELECT g.policy, p.name, g.doc, NULL AS owner_arn, NULL AS owner_kind, NULL AS owner
FROM given g JOIN iam_policy p ON p.arn = g.policy
UNION ALL
SELECT g.policy, l.value ->> 'PolicyName', g.doc, i.arn, i.kind, i.name
FROM identity i, json_each(i.inline_policies) l JOIN given g ON g.policy = 'inline:' || i.arn || ':' || (l.value ->> 'PolicyName');

-- Their statements.
CREATE TEMP VIEW statement AS
SELECT d.policy, s.key AS position, s.value AS body
FROM document d,
     json_each(iif(json_type(d.doc, '$.Statement') = 'object', json_array(d.doc -> 'Statement'), d.doc -> 'Statement')) s;

-- The actions each statement loses; first: the first statement of the policy to lose it.
CREATE TEMP VIEW removed AS
SELECT policy, position, action, min(n) AS n,
       row_number() OVER (PARTITION BY policy, action ORDER BY position) = 1 AS first
FROM chosen WHERE edit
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
       (SELECT json_group_array(r.action ORDER BY r.position, r.n) FROM removed r WHERE r.policy = d.policy AND r.first) AS actions,
       (SELECT min(g.n) FROM chosen g WHERE g.policy = d.policy AND g.edit) AS n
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

INSERT INTO step
SELECT 0, 0, 'deny', p.kind, json_array(p.name, d.name, s.doc), json_array(p.name, d.name), NULL, json_array(json(s.change))
FROM principal p, deny_name d,
     (SELECT json_object('Statement', json((SELECT json_group_array(json(body) ORDER BY n)
                                            FROM (SELECT n, body FROM deny_statement UNION ALL SELECT 1e9, body FROM protect_statement))),
                         'Version', '2012-10-17') AS doc,
             json_group_array(json(change) ORDER BY n) AS change, count(*) AS actions FROM deny_statement) s
WHERE s.actions > 0
UNION ALL
SELECT n + 1, 0, 'edit inline', owner_kind, json_array(owner, name, after), json_array(owner, name, before),
       json_array(owner, name), json_array(json(actions), name, owner)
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
       json_array(e.policy), json_array(json(e.actions), e.name)
FROM saved_edited e JOIN version v ON v.policy = e.policy AND v.is_default;

-- Whether AWS takes the new deny: its characters, those of the inline policies that the principal has, and the most for all
-- of them together, without white space (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html).
-- What an edit saves isn't counted.
CREATE TEMP VIEW room AS
SELECT p.kind, length(s.command ->> 2) AS needs, f.inline_chars AS has, f.earlier_chars AS earlier, iif(p.kind = 'user', 2048, 10240) AS most
FROM step s, principal p, finding f WHERE s.step = 'deny';

-- The policies to remove or narrow if it doesn't. A role's trust policy is one only if it lets the principal in by itself:
-- no other grant reaches that role.
CREATE TEMP VIEW to_narrow AS
SELECT policy, min(n) AS n FROM chosen c
WHERE NOT trust OR EXISTS (SELECT 1 FROM json_each(c.targets) t
                           WHERE t.value NOT IN (SELECT r.value FROM chosen o, json_each(o.targets) r WHERE NOT o.trust))
GROUP BY policy;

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
WHERE arn <> (SELECT principal FROM finding);

-- Who keeps a policy this fix detaches: its holders, except through the principal's own groups.
CREATE TEMP VIEW keeps AS
SELECT e.policy, e.name AS policy_name, e.n, i.arn
FROM saved_edited e JOIN identity i
WHERE e.owner IS NULL AND e.after IS NULL AND i.arn <> (SELECT principal FROM finding)
  AND i.arn IN (SELECT h.arn FROM holder h WHERE h.policy = e.policy
                AND (h.through IS NULL OR h.through NOT IN (SELECT arn FROM own_group)));

-- An ARN that is not in the snapshot is named by what follows its last /.
INSERT INTO who
SELECT m.arn, i.kind, coalesce(i.name, replace(m.arn, rtrim(m.arn, replace(m.arn, '/', '')), '')), max(m.affected)
FROM (SELECT arn, 0 AS affected FROM principal
      UNION ALL SELECT arn, 1 FROM affected
      UNION ALL SELECT arn, 0 FROM keeps
      UNION ALL SELECT t.value, 0 FROM chosen c, json_each(c.targets) t WHERE c.assume) m LEFT JOIN identity i ON i.arn = m.arn
GROUP BY m.arn;

------------------------------------------------------- checks and notes

INSERT INTO remark
SELECT -1, 0, 'before', 'pass role', json_array(arn), json_array(kind)
FROM principal WHERE EXISTS (SELECT 1 FROM blocked WHERE lower(action) = 'iam:passrole')
UNION ALL
SELECT 0, 0, 'before', 'earlier fixes', json_array(kind, kind), json_array(kind)
FROM room WHERE has + needs <= most AND has + earlier + needs > most
UNION ALL
SELECT 0, min(c.n), 'before', 'assume role', json_array(p.arn, json(c.targets)), json_array(p.kind, json(c.targets))
FROM principal p, chosen c WHERE c.trust AND c.targets IS NOT NULL GROUP BY c.targets
UNION ALL
SELECT e.n + 1, 0, 'before', 'five versions', json_array(e.policy, s.version_id), json_array(s.version_id, e.name)
FROM saved_edited e JOIN spare_version s ON s.policy = e.policy
UNION ALL
SELECT e.n + 1, 1, 'before', 'stale version', json_array(v.version_id, e.policy), json_array(e.name, v.version_id)
FROM saved_edited e JOIN version v ON v.policy = e.policy AND v.is_default
UNION ALL
SELECT n + 1, 0, 'before', 'stale inline', json_array(name, owner_kind, owner), json_array(name, owner_kind, owner)
FROM saved_edited WHERE owner IS NOT NULL
UNION ALL
SELECT n + 1, 1, 'note', 'stays attached', json_array(policy_name, json_group_array(arn ORDER BY arn)), '[]'
FROM keeps GROUP BY policy
UNION ALL
SELECT 1e9, 0, 'before', iif(count(*) = 1, 'affects one', 'affects many'), json_array(count(*)), json_array(count(*))
FROM affected HAVING count(*) > 0;

------------------------------------------------------- why there is no fix

-- The first reason there is none: what was asked, then each grant, then each edited policy.
INSERT INTO no_fix
SELECT name, args FROM (
  SELECT 1 AS stage, 0 AS n, iif(EXISTS (SELECT 1 FROM path p WHERE f.control IN (p.body ->> 'control', p.body ->> '$.also.control')),
                                 'no grants', 'unknown control') AS name, json_array(f.control) AS args
  FROM finding f WHERE NOT EXISTS (SELECT 1 FROM evidence)
  UNION ALL
  SELECT 2, 0, 'no path', json_array(control) FROM finding WHERE NOT EXISTS (SELECT 1 FROM blocked)
  UNION ALL
  SELECT 3, 0, CASE WHEN principal NOT GLOB '*:*:iam:*:*:*' THEN 'not an ARN'
                    WHEN principal NOT GLOB '*:*:iam:*:*:user/*' AND principal NOT GLOB '*:*:iam:*:*:role/*' THEN 'wrong kind'
                    ELSE 'no principal' END, json_array(principal)
  FROM finding WHERE NOT EXISTS (SELECT 1 FROM principal)
  UNION ALL
  SELECT 4, n, 'no role', json_array(policy) FROM chosen WHERE trust AND coalesce(json_array_length(targets), 0) = 0
  UNION ALL
  SELECT 4, c.n, 'not granted', json_array('#' || c.position, c.policy, c.action) -- the edit would change nothing
  FROM chosen c WHERE c.edit AND NOT EXISTS (SELECT 1 FROM statement s, json_each(s.body, '$.Action') a
                                             WHERE s.policy = c.policy AND s.position = c.position AND lower(a.value) = lower(c.action))
  UNION ALL
  SELECT 5, n, 'no default', json_array(policy)
  FROM saved_edited WHERE owner IS NULL AND after IS NOT NULL AND policy NOT IN (SELECT policy FROM version WHERE is_default)
  UNION ALL
  SELECT 5, e.n, 'not attached', json_array(e.policy, f.principal)
  FROM saved_edited e, finding f WHERE e.owner IS NULL AND e.after IS NULL AND e.policy NOT IN (SELECT policy FROM detach)
  UNION ALL
  SELECT 6, 0, 'no command', '[]' WHERE NOT EXISTS (SELECT 1 FROM step)
  UNION ALL
  SELECT 7, 0, 'no room', json_array(kind, has, needs, most, (SELECT group_concat(action, ' and ' ORDER BY n) FROM blocked),
                                     (SELECT group_concat('policy ' || policy, ', ' ORDER BY n) FROM to_narrow))
  FROM room WHERE has + needs > most
) ORDER BY stage, n LIMIT 1;
