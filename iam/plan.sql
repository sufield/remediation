-- The plan: what choose.sql decided, for write.sql to turn into commands and
-- words. It holds facts and names, never a sentence or a command. Every list
-- is a JSON array. A name here is a name in catalog.sql.

-- The changes to make, in order of (n, sub).
CREATE TEMP TABLE step (
  n INTEGER,   -- which policy it changes: 0 is the new deny, then each edited policy
  sub INTEGER, -- its place among the steps for that policy
  step TEXT,   -- what to do: 'deny', 'edit inline', 'delete inline', 'detach', 'delete version' or 'new version'
  kind TEXT,   -- whose policy it changes: 'user', 'role' or 'group'; '' for a managed policy itself
  command TEXT, -- list: the arguments of the command
  undo TEXT,   -- list: the arguments of the command that undoes it; NULL: nothing can
  show TEXT,   -- list: the arguments of the command that shows what is there now; NULL: not needed
  change TEXT  -- list: what the change is about. A list in it holds actions, each a name or [name, [ARNs it is denied on]]; NULL: not told
);

-- The user or role to fix, everyone else affected, and every other ARN the text names.
CREATE TEMP TABLE who (
  arn TEXT PRIMARY KEY,
  kind TEXT,       -- 'user', 'role' or 'group'; NULL: not in the snapshot
  name TEXT,
  affected INTEGER -- 1: the fix changes the access of this one too
);

-- The checks and notes that apply, in order of (n, sub).
CREATE TEMP TABLE remark (
  n INTEGER,      -- with sub, the step it is about, if that step can show what is there now
  sub INTEGER,
  use TEXT,       -- 'before': a check to do first; 'note': good to know
  name TEXT,      -- which check or note
  args TEXT,      -- list: the arguments of its full text; a list in it holds ARNs
  short_args TEXT -- list: the same for its short text
);

-- Why there is no fix: one row, or none if there is a fix.
CREATE TEMP TABLE no_fix (
  name TEXT, -- which reason
  args TEXT  -- list: its arguments
);
