-- The library's decisions, one view each, in the order they are made. They
-- read the snapshot (ec2_instance) and catalog.sql, and write nothing to
-- either. transform has already refused a snapshot with a missing or unknown
-- state, region, HttpTokens or HttpEndpoint, or with an instance stored twice.

-- The instance to fix. Whether it has a public IP is transform's answer.
CREATE TEMP VIEW instance AS
SELECT e.arn, e.instance_id AS id, e.region, e.state,
       substr(e.instance_profile_arn, instr(e.instance_profile_arn, '/') + 1) AS profile, -- its name, after any path
       e.metadata_options ->> 'HttpTokens' AS tokens,
       e.metadata_options ->> 'HttpEndpoint' AS endpoint,
       e.metadata_options ->> 'HttpPutResponseHopLimit' AS hop_limit,
       (SELECT a.value ->> '$.properties.compute.network.has_public_ip'
        FROM json_each(i.observation, '$.assets') a WHERE a.value ->> 'id' = e.arn) AS has_public_ip
FROM input i JOIN ec2_instance e ON e.arn = i.instance;

-- Why there is no fix, the first reason that holds; no row if there is a fix.
CREATE TEMP VIEW problem AS
SELECT printf(m.text, iif(r.name = 'unknown control', r.control, r.instance), r.state) AS text
FROM (SELECT i.control, i.instance, e.state,
             CASE WHEN i.control NOT IN ('CTL.EC2.IMDSV2.001', 'CTL.EC2.PUBLIC.001') THEN 'unknown control'
                  WHEN e.arn IS NULL THEN 'not in snapshot'
                  WHEN e.state IN ('terminated', 'shutting-down') THEN 'gone'
                  WHEN i.control = 'CTL.EC2.PUBLIC.001' THEN 'public IP'
                  WHEN e.tokens = 'required' THEN 'tokens required'
                  WHEN e.endpoint = 'disabled' THEN 'endpoint disabled' END AS name
      FROM input i LEFT JOIN instance e) r
JOIN message m ON m.name = r.name;

-- Every command line, each word quoted for bash and zsh here and nowhere else.
CREATE TEMP VIEW shell AS
SELECT t.name, printf(t.template, words ->> 0, words ->> 1, words ->> 2, words ->> 3) AS line
FROM command_text t,
     -- bare if it has only characters the shell leaves alone, else in single quotes, with ' written as '\''
     (SELECT (SELECT json_group_array(iif(w.value <> '' AND w.value NOT GLOB '*[^a-zA-Z0-9_+=,.@:/-]*', w.value,
                                          '''' || replace(w.value, '''', '''\''''') || '''') ORDER BY w.key)
              FROM json_each(json_array(e.region, e.id,
                                        strftime('%Y-%m-%dT%H:%M:%SZ', i.captured_at, '-14 days'),
                                        strftime('%Y-%m-%dT%H:%M:%SZ', i.captured_at))) w) AS words
      FROM input i, instance e);

-- The risk, in plain words, and what the fix changes.
CREATE TEMP VIEW summary AS
SELECT printf(m.text, e.id, e.region,
              (SELECT printf(text, e.profile) FROM message WHERE name = iif(e.profile <> '', 'profile', 'no profile')),
              iif(e.has_public_ip, (SELECT text FROM message WHERE name = 'public'), '')) AS text
FROM message m, instance e WHERE m.name = 'summary';

-- What to check before running, in order of n.
CREATE TEMP VIEW warning AS
SELECT 1 AS n, printf(m.text, c.line) AS text
FROM message m, shell c WHERE m.name = 'old software' AND c.name = 'recent use'
UNION ALL
SELECT 2, m.text FROM message m, instance e
WHERE m.name = CASE WHEN e.hop_limit IS NULL THEN 'hop limit missing' WHEN e.hop_limit = 1 THEN 'hop limit 1' END
UNION ALL
SELECT 3, text FROM message WHERE name = 'template'
UNION ALL
SELECT 4, m.text FROM message m, instance e WHERE m.name = 'stolen keys' AND e.profile <> ''
UNION ALL
SELECT 5, printf(m.text, i.captured_at, c.line)
FROM message m, input i, shell c WHERE m.name = 'stale' AND c.name = 'show';

-- The final rows, in order: the reason there is no fix, or the fix.
CREATE TEMP VIEW answer AS
SELECT kind, text FROM (
  SELECT 1 AS part, 0 AS n, 'no fix' AS kind, text FROM problem
  UNION ALL
  SELECT * FROM (
    SELECT 2, 0, 'summary', text FROM summary
    UNION ALL SELECT 3, 0, name, line FROM shell WHERE name IN ('command', 'undo')
    UNION ALL SELECT 4, n, 'warning', text FROM warning)
  WHERE NOT EXISTS (SELECT 1 FROM problem))
ORDER BY part, n;
