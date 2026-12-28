-- The library's decisions, one view each, in the order they are made. They
-- read the snapshot (vpc_security_group) and catalog.sql, and write nothing to
-- either. Which rules open port 22, and whose addresses they let in, is
-- transform's answer: nothing here opens a rule of the snapshot. transform has
-- already refused a snapshot with an unreadable rule, or with a group stored twice.

-- The group of the finding.
CREATE TEMP VIEW this_group AS
SELECT g.group_id AS id, g.region FROM input i JOIN vpc_security_group g ON g.arn = i.security_group;

-- Every rule that opens port 22 to a range. is_fixed: to private addresses, so
-- the fix removes it. The others are for IPv6.
CREATE TEMP VIEW rule AS
SELECT list.key = 'SSH' AS is_fixed, r.key AS n, r.value ->> 'Protocol' AS protocol, r.value ->> 'FromPort' AS from_port, r.value ->> 'ToPort' AS to_port,
       r.value ->> 'Range' AS range, r.value ->> 'Description' AS description,
       r.value ->> 'Public' AS public, r.value ->> 'Everyone' AS everyone, r.value ->> 'Unknown' AS unknown,
       r.value -> 'Owners' AS owners, r.value -> 'Unsure' AS unsure,
       CASE WHEN r.value ->> 'Protocol' = '-1' THEN 'every port and protocol'
            WHEN r.value ->> 'FromPort' = r.value ->> 'ToPort' THEN 'TCP port ' || (r.value ->> 'FromPort')
            ELSE 'TCP ports ' || (r.value ->> 'FromPort') || ' to ' || (r.value ->> 'ToPort') END AS opens
FROM input i, json_each(i.found) list, json_each(list.value) r
WHERE list.key IN ('SSH', 'IPv6') AND list.type = 'array';

-- Each VPC whose addresses are in a rule to fix. sure is false if nobody knows
-- whether it is connected.
CREATE TEMP VIEW rule_vpc AS
SELECT n, sure, v.key AS m, v.value ->> 'ID' AS id, v.value ->> 'Name' AS name, v.value ->> 'Peering' AS peering,
       v.value ->> 'Account' AS account, v.value ->> 'Region' AS region,
       iif(v.value ->> 'Name' = '', v.value ->> 'ID', printf('%s (%s)', v.value ->> 'Name', v.value ->> 'ID')) AS label
FROM (SELECT n, true AS sure, owners AS list FROM rule WHERE is_fixed UNION ALL SELECT n, false, unsure FROM rule WHERE is_fixed) l, json_each(l.list) v
WHERE v.type = 'object';

-- Each of them once. Sure for one rule is sure.
CREATE TEMP VIEW peer AS
SELECT id, name, peering, label, max(sure) AS sure FROM rule_vpc GROUP BY id;

-- Why there is no fix, the first reason that holds; no row if there is a fix.
CREATE TEMP VIEW no_fix AS
SELECT s.text AS short, printf(m.text, iif(r.name = 'unknown control', r.control, r.security_group)) AS text
FROM (SELECT i.control, i.security_group,
             CASE WHEN i.control NOT IN (SELECT control FROM control_text) THEN 'unknown control'
                  WHEN NOT EXISTS (SELECT 1 FROM this_group) THEN 'not in snapshot'
                  WHEN NOT EXISTS (SELECT 1 FROM rule WHERE is_fixed) THEN 'no problem' END AS name
      FROM input i) r
JOIN message m ON m.name = r.name JOIN short s ON s.name = r.name;

-- Every command line, each word quoted for bash and zsh here and nowhere else.
CREATE TEMP VIEW shell AS
SELECT w.name, w.n, printf(t.template, words ->> 0, words ->> 1, words ->> 2, w.port, words ->> 3) AS line
FROM command_text t JOIN
     -- bare if it has only characters the shell leaves alone, else in single quotes, with ' written as '\''
     (SELECT l.name, l.n, l.port, (SELECT json_group_array(iif(v.value <> '' AND v.value NOT GLOB '*[^a-zA-Z0-9_+=,.@:/-]*', v.value,
                                                               '''' || replace(v.value, '''', '''\''''') || '''') ORDER BY v.key)
                                   FROM json_each(l.list) v) AS words
      FROM (SELECT 'show' AS name, 0 AS n, '' AS port, json_array(region, id) AS list FROM this_group
            UNION ALL
            SELECT 'command', r.n, CASE WHEN r.protocol = '-1' THEN '' WHEN r.from_port = r.to_port THEN ' --port ' || r.from_port ELSE ' --port ' || r.from_port || '-' || r.to_port END,
                   json_array(g.region, g.id, iif(r.protocol = '-1', 'all', r.protocol), r.range)
            FROM this_group g, rule r WHERE r.is_fixed
            UNION ALL -- without what the rule doesn't have: json_patch drops every null
            SELECT 'undo', r.n, '', json_array(g.region, g.id, json_array(json_patch('{}', json_object(
                     'IpProtocol', r.protocol, 'FromPort', iif(r.protocol = '-1', NULL, r.from_port), 'ToPort', iif(r.protocol = '-1', NULL, r.to_port),
                     'IpRanges', json_array(json_patch('{}', json_object('CidrIp', r.range, 'Description', nullif(r.description, ''))))))) || '')
            FROM this_group g, rule r WHERE r.is_fixed) l) w
  ON w.name = t.name;

-- How far the rules to fix reach together, and who gets in.
CREATE TEMP VIEW reach AS
SELECT CASE WHEN everyone THEN 'everyone' WHEN public THEN 'public' WHEN unsure THEN 'private, unsure' ELSE 'private' END AS reach,
       CASE others WHEN 0 THEN CASE unsure WHEN 0 THEN CASE WHEN NOT own THEN 'unknown' WHEN unknown THEN 'partly own' ELSE 'own' END
                                           WHEN 1 THEN 'unsure VPC' ELSE 'unsure VPCs' END
                   WHEN 1 THEN 'another VPC' ELSE 'other VPCs' END AS who,
       NOT public AS private, ranges, iif(others, others, unsure) AS vpcs, others > 0 AS sure
FROM (SELECT max(everyone) AS everyone, max(public) AS public, max(unknown) AS unknown, count(DISTINCT range) AS ranges FROM rule WHERE is_fixed),
     (SELECT count(*) FILTER (WHERE sure AND peering <> '') AS others, count(*) FILTER (WHERE NOT sure) AS unsure, count(*) FILTER (WHERE peering = '') AS own FROM peer);

-- Problem and Why. Why has room for 27 characters of a VPC: a longer name gives way to the ID.
CREATE TEMP VIEW headline AS
SELECT iif(r.private AND r.ranges > 1, 'SSH is open to private address ranges', t.problem) AS problem,
       printf(t.why, iif(r.ranges = 1, (SELECT range FROM rule WHERE is_fixed), r.ranges || ' private ranges')) || ' ' ||
       printf(w.text, iif(r.vpcs = 1, (SELECT iif(length(name) BETWEEN 1 AND 27, name, id) FROM peer WHERE peering <> '' AND sure = r.sure), r.vpcs)) AS why
FROM reach r JOIN reach_text t ON t.reach = r.reach JOIN who_text w ON w.who = r.who AND w.private = r.private;

-- What Details says of each rule to fix, in one text.
CREATE TEMP VIEW each_rule AS
SELECT group_concat('A rule lets in ' || r.range || ' on ' || r.opens || '.'
         || coalesce((SELECT ' ' || text FROM message WHERE name = CASE WHEN r.everyone THEN 'everyone' WHEN r.public THEN 'public' END), '')
         || coalesce((SELECT group_concat(' ' || printf(m.text, v.label, v.account, v.region, v.peering), '' ORDER BY v.sure DESC, v.m)
                      FROM rule_vpc v JOIN message m ON m.name = CASE WHEN NOT v.sure THEN 'unsure' WHEN v.peering = '' THEN 'own' ELSE 'owner' END
                      WHERE v.n = r.n), '')
         || coalesce((SELECT ' ' || text FROM message
                      WHERE r.unknown AND name = iif(EXISTS (SELECT 1 FROM rule_vpc v WHERE v.n = r.n), 'partly unknown', 'unknown')), ''), ' ' ORDER BY r.n) AS text
FROM rule r WHERE r.is_fixed;

-- What to know, in order of n: a check to do before running, or a note. It is
-- there once for each fill, which fills the %s in its short text.
CREATE TEMP VIEW warning AS
SELECT 1 AS n, 0 AS m, 'before' AS kind, name, text,
       (SELECT group_concat(range || iif(everyone, ' (the whole internet)', ''), ', ') FROM (SELECT DISTINCT range, everyone FROM rule WHERE is_fixed ORDER BY n)) AS fill, '' AS fill2
FROM message WHERE name = 'ssh'
UNION ALL
SELECT 2, r.n, 'before', m.name, m.text, r.range, r.opens FROM message m, rule r WHERE m.name = 'wide' AND r.is_fixed AND r.opens <> 'TCP port 22'
UNION ALL
SELECT 3, 0, 'note', name, text, '', '' FROM message WHERE name = 'both' AND NOT (SELECT private FROM reach)
UNION ALL
SELECT 4, r.n, 'note', m.name, printf(m.text, (SELECT group_concat(range || iif(everyone, ' (the whole internet)', ''), ', ' ORDER BY n) FROM rule WHERE NOT is_fixed)),
       r.range || iif(r.everyone, ', the whole internet', ''), ''
FROM message m, rule r WHERE m.name = 'ipv6' AND NOT r.is_fixed
UNION ALL
SELECT 5, p.key, 'note', m.name, printf(m.text, (SELECT group_concat(value, ', ' ORDER BY key) FROM json_each(i.found, '$.PrefixLists'))), p.value, ''
FROM message m, input i, json_each(i.found, '$.PrefixLists') p WHERE m.name = 'prefix list' AND p.type = 'text'
UNION ALL -- only in Details: it has no short text
SELECT 6, 0, 'note', name, text, '', '' FROM message WHERE name = 'public only'
UNION ALL
SELECT 7, 0, 'note', name, text, '', '' FROM message WHERE name = 'sessions'
UNION ALL
SELECT 8, 0, 'note', name, text, '', '' FROM message WHERE name = 'undo'
UNION ALL
SELECT 9, 0, 'note', m.name, printf(m.text, i.captured_at, (SELECT '`' || line || '`' FROM shell WHERE name = 'show')), i.captured_at, ''
FROM message m, input i WHERE m.name = 'stale';

-- The final rows, in order: the reason there is no fix, or the fix.
CREATE TEMP VIEW answer AS
SELECT kind, text FROM (
  SELECT 1 AS part, 0 AS n, 0 AS m, 0 AS o, 'no fix' AS kind, short AS text FROM no_fix
  UNION ALL SELECT 2, 0, 0, 0, 'details', text FROM no_fix
  UNION ALL
  SELECT * FROM (
    SELECT 3, 0, 0, 0, 'problem', problem FROM headline
    UNION ALL SELECT 4, 0, 0, 0, 'why', why FROM headline
    UNION ALL SELECT 5, n, 0, 0, name, line FROM shell WHERE name IN ('command', 'undo')
    UNION ALL
    SELECT 6, row_number() OVER (ORDER BY sure DESC, id), 0, 0, 'affects',
           'VPC ' || label || CASE WHEN peering = '' THEN ', the group''s own' ELSE ', through peering ' || peering || iif(sure, '', ', may be able to connect') END
    FROM peer
    UNION ALL
    SELECT 7, w.n, w.m, s.rowid, w.kind, printf(s.text, w.fill, w.fill2) FROM warning w JOIN short s ON s.name = w.name
    UNION ALL
    SELECT 8, 0, 0, 0, 'details', printf(m.text, g.id, g.region, e.text) || char(10, 10) || (SELECT group_concat(text, char(10, 10) ORDER BY n) FROM (SELECT DISTINCT n, text FROM warning))
    FROM message m, this_group g, each_rule e WHERE m.name = 'summary')
  WHERE NOT EXISTS (SELECT 1 FROM no_fix))
ORDER BY part, n, m, o;
