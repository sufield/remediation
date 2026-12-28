-- The library's decisions, one view each, in the order they are made. They
-- read the snapshot (rds_db_instance) and catalog.sql, and write nothing to
-- either. What the security groups let in is transform's answer: nothing here
-- opens a rule of the snapshot. transform has already refused a snapshot with an
-- unknown setting, or with a database stored twice.

-- The database of the finding.
CREATE TEMP VIEW instance AS
SELECT d.db_instance_identifier AS id, d.region, d.publicly_accessible, d.storage_encrypted,
       i.found ->> 'Cluster' AS cluster, i.found ->> 'MaybeAWSOwnedKey' AS maybe_encrypted,
       i.found ->> 'Port' AS port, i.found ->> 'Inbound' AS inbound,
       -- RDS has clusters of its own beside Aurora: Multi-AZ DB clusters. No instance of one can be modified.
       i.found ->> 'Cluster' <> '' AND i.found ->> 'Engine' NOT GLOB 'aurora*' AS in_multi_az_cluster
FROM input i JOIN rds_db_instance d ON d.arn = i.database;

-- The rules that Details and the notes name: those that let the internet in, or
-- may do so. If there is none, all of them.
CREATE TEMP VIEW rule AS
SELECT r.key AS n, r.value ->> 'Group' AS group_id, r.value ->> 'Protocol' AS protocol,
       r.value ->> 'FromPort' AS from_port, r.value ->> 'ToPort' AS to_port, r.value ->> 'Peer' AS peer
FROM input i, instance d, json_each(i.found, '$.Rules') r
WHERE r.type = 'object' AND (r.value ->> 'Inbound' <> 'no public' OR d.inbound = 'no public');

-- Why there is no fix, the first reason that holds; no row if there is a fix.
CREATE TEMP VIEW no_fix_name AS
SELECT name FROM (
  SELECT CASE WHEN c.topic = 'incomplete' AND d.maybe_encrypted THEN 'aurora'
              WHEN c.topic IS NULL OR c.topic = 'incomplete' THEN 'unknown control'
              WHEN d.id IS NULL THEN 'not in snapshot'
              WHEN c.topic = 'public' AND NOT d.publicly_accessible
                OR c.topic = 'encrypt' AND (d.storage_encrypted OR d.maybe_encrypted) THEN 'no problem'
              WHEN d.in_multi_az_cluster THEN c.topic || ', cluster'
              WHEN c.topic = 'encrypt' THEN 'encrypt' END AS name
  FROM input i LEFT JOIN control_text c ON c.control = i.control LEFT JOIN instance d)
WHERE name IS NOT NULL;

-- Every command line, each word quoted for bash and zsh here and nowhere else.
CREATE TEMP VIEW shell AS
SELECT t.name, w.word AS about, printf(t.template, words ->> 0, words ->> 1) AS line
FROM command_text t JOIN
     -- bare if it has only characters the shell leaves alone, else in single quotes, with ' written as '\''
     (SELECT l.kind, l.word, (SELECT json_group_array(iif(v.value <> '' AND v.value NOT GLOB '*[^a-zA-Z0-9_+=,.@:/-]*', v.value,
                                                          '''' || replace(v.value, '''', '''\''''') || '''') ORDER BY v.key)
                              FROM json_each(json_array(l.region, l.word)) v) AS words
      FROM (SELECT 'database' AS kind, region, id AS word FROM instance
            UNION ALL SELECT 'cluster', region, cluster FROM instance
            UNION ALL SELECT DISTINCT 'group', d.region, r.group_id FROM instance d, rule r) l) w
  ON w.kind = iif(t.name IN ('cluster', 'group'), t.name, 'database');

CREATE TEMP VIEW no_fix AS
SELECT s.text AS short,
       CASE WHEN r.name = 'unknown control' THEN printf(m.text, i.control)
            WHEN r.name IN ('not in snapshot', 'no problem') THEN printf(m.text, i.database)
            ELSE printf(m.text, d.id, d.region, d.cluster, (SELECT line FROM shell WHERE name = 'cluster')) END AS text
FROM input i JOIN no_fix_name r JOIN message m ON m.name = r.name JOIN short s ON s.name = r.name LEFT JOIN instance d;

-- What Details says of the groups and their rules, in one text.
CREATE TEMP VIEW each_rule AS
SELECT coalesce(group_concat('Security group ' || r.group_id || CASE
         WHEN r.protocol = '' THEN ' isn''t in the snapshot'
         ELSE ' lets in ' || CASE substr(r.peer, 1, 3) WHEN 'pl-' THEN 'prefix list ' WHEN 'sg-' THEN 'security group ' ELSE '' END || r.peer || CASE
           WHEN r.protocol = '-1' THEN ' on every port'
           WHEN r.from_port = r.to_port THEN ' on TCP port ' || r.from_port
           ELSE ' on TCP ports ' || r.from_port || ' to ' || r.to_port END END || '.', ' ' ORDER BY r.n),
         (SELECT text FROM message WHERE name = 'no rule'))
       -- what the doubt is about; a group that isn't there says so itself
       || coalesce((SELECT ' ' || group_concat(m.text, ' ' ORDER BY m.name DESC) FROM message m, instance d
                    WHERE d.inbound = 'not certain'
                      AND (m.name = 'prefix list' AND EXISTS (SELECT 1 FROM rule WHERE peer GLOB 'pl-*')
                           OR m.name = 'no port' AND d.port = 0 AND EXISTS (SELECT 1 FROM rule WHERE protocol = 'tcp'))), '') AS text
FROM rule r;

-- What to know, in order of n: a check to do before running, or a note.
-- fill is what fills the %s in its short text.
CREATE TEMP VIEW warning AS
SELECT 1 AS n, 'before' AS kind, name, text, '' AS fill FROM message WHERE name = 'outside'
UNION ALL -- only in Details: it has no short text
SELECT 2, 'note', name, text, '' FROM message WHERE name = 'at once'
UNION ALL -- the commands are notes of their own: see answer
SELECT 3, 'note', name, text, '' FROM message WHERE name = 'group'
UNION ALL
SELECT 4, 'note', name, text, '' FROM message WHERE name = 'undo'
UNION ALL
SELECT 5, 'note', m.name, printf(m.text, i.captured_at, (SELECT '`' || line || '`' FROM shell WHERE name = 'show')), i.captured_at
FROM message m, input i WHERE m.name = 'stale';

-- The final rows, in order: the reason there is no fix, or the fix.
CREATE TEMP VIEW answer AS
SELECT kind, text FROM (
  SELECT 1 AS part, 0 AS n, 0 AS m, 'no fix' AS kind, short AS text FROM no_fix
  UNION ALL SELECT 2, 0, 0, 'details', text FROM no_fix
  UNION ALL
  SELECT * FROM (
    SELECT 3, 0, 0, 'problem', text FROM short WHERE name = 'problem'
    UNION ALL SELECT 4, 0, 0, 'why', t.why FROM inbound_text t JOIN instance d ON d.inbound = t.inbound
    UNION ALL SELECT 5, 0, 0, name, line FROM shell WHERE name IN ('command', 'undo')
    UNION ALL
    SELECT 6, w.n, s.rowid, w.kind, printf(s.text, w.fill) FROM warning w JOIN short s ON s.name = w.name
    UNION ALL -- right after the note on the group, only for a group that lets the internet in, or may do so
    SELECT 6, 3, 1000 + row_number() OVER (ORDER BY c.about), 'note', printf(s.text, c.about, c.line)
    FROM shell c JOIN short s ON s.name = 'see group' JOIN instance d WHERE c.name = 'group' AND d.inbound <> 'no public'
    UNION ALL
    SELECT 7, 0, 0, 'details', printf(m.text, d.id, d.region, t.why, e.text) || char(10, 10) || (SELECT group_concat(text, char(10, 10) ORDER BY n) FROM warning)
    FROM message m, instance d, each_rule e JOIN inbound_text t ON t.inbound = d.inbound WHERE m.name = 'summary')
  WHERE NOT EXISTS (SELECT 1 FROM no_fix_name))
ORDER BY part, n, m;
