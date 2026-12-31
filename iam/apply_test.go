package iam

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// run changes the snapshot's policy tables the way each command would change
// AWS, and fails the test on a command AWS would refuse.
func run(t *testing.T, db *sql.DB, commands []string) {
	t.Helper()
	for _, c := range commands {
		if err := apply(db, c); err != nil {
			t.Fatalf("%s\n  %v", c, err)
		}
	}
}

// words splits a bash command line: single quotes, backslash escapes.
func words(line string) ([]string, error) {
	var out []string
	var w strings.Builder
	in, quoted := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quoted:
			if c == '\'' {
				quoted = false
			} else {
				w.WriteByte(c)
			}
		case c == '\'':
			quoted, in = true, true
		case c == '\\' && i+1 < len(line):
			i++
			w.WriteByte(line[i])
			in = true
		case c == ' ':
			if in {
				out = append(out, w.String())
				w.Reset()
				in = false
			}
		case strings.ContainsRune("\"$`;&|<>(){}*?!#\n", rune(c)):
			return nil, fmt.Errorf("unquoted %q", c)
		default:
			w.WriteByte(c)
			in = true
		}
	}
	if quoted {
		return nil, fmt.Errorf("unclosed quote")
	}
	if in {
		out = append(out, w.String())
	}
	return out, nil
}

func apply(db *sql.DB, line string) error {
	w, err := words(line)
	if err != nil {
		return err
	}
	if len(w) < 3 || w[0] != "aws" || w[1] != "iam" {
		return fmt.Errorf("not an aws iam command")
	}
	op, flags := w[2], map[string]string{}
	for i := 3; i < len(w); i++ {
		if !strings.HasPrefix(w[i], "--") {
			return fmt.Errorf("stray argument %q", w[i])
		}
		if w[i] == "--set-as-default" {
			flags[w[i]] = "yes"
			continue
		}
		if i+1 >= len(w) {
			return fmt.Errorf("%s has no value", w[i])
		}
		flags[w[i]] = w[i+1]
		i++
	}
	if doc, ok := flags["--policy-document"]; ok && !json.Valid([]byte(doc)) {
		return fmt.Errorf("policy document is not JSON")
	}
	verb, kind, _ := strings.Cut(op, "-")
	kind = strings.TrimSuffix(kind, "-policy")
	table, name := "iam_"+kind, flags["--"+kind+"-name"]
	arn := flags["--policy-arn"]
	switch op {
	case "create-policy-version":
		var n, top int
		rows, err := db.Query(`SELECT version_id FROM iam_policy_version WHERE policy_arn = ?`, arn)
		if err != nil {
			return err
		}
		for rows.Next() {
			var v string
			rows.Scan(&v)
			k, _ := strconv.Atoi(strings.TrimPrefix(v, "v"))
			n, top = n+1, max(top, k)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if n >= 5 {
			return fmt.Errorf("LimitExceeded: %s has 5 versions", arn)
		}
		if flags["--set-as-default"] == "" {
			return fmt.Errorf("want --set-as-default")
		}
		if _, err := db.Exec(`UPDATE iam_policy_version SET is_default = 0 WHERE policy_arn = ?`, arn); err != nil {
			return err
		}
		if _, err := db.Exec(`INSERT INTO iam_policy_version VALUES (?, ?, 1, ?)`, arn, "v"+strconv.Itoa(top+1), flags["--policy-document"]); err != nil {
			return err
		}
		return one(db.Exec(`UPDATE iam_policy SET policy = ? WHERE arn = ?`, flags["--policy-document"], arn))
	case "delete-policy-version":
		return one(db.Exec(`DELETE FROM iam_policy_version WHERE policy_arn = ? AND version_id = ? AND is_default = 0`, arn, flags["--version-id"]))
	case "set-default-policy-version":
		if err := one(db.Exec(`UPDATE iam_policy_version SET is_default = 1 WHERE policy_arn = ? AND version_id = ?`, arn, flags["--version-id"])); err != nil {
			return err
		}
		if _, err := db.Exec(`UPDATE iam_policy_version SET is_default = 0 WHERE policy_arn = ? AND version_id <> ?`, arn, flags["--version-id"]); err != nil {
			return err
		}
		return one(db.Exec(`UPDATE iam_policy SET policy = (SELECT document FROM iam_policy_version WHERE policy_arn = ? AND version_id = ?) WHERE arn = ?`, arn, flags["--version-id"], arn))
	}
	if !slices.Contains([]string{"user", "role", "group"}, kind) || name == "" {
		return fmt.Errorf("unknown command %s", op)
	}
	switch verb {
	case "attach", "detach":
		return edit(db, table, "attached_policy_arns", name, func(list []json.RawMessage) ([]json.RawMessage, error) {
			q, _ := json.Marshal(arn)
			i := slices.IndexFunc(list, func(r json.RawMessage) bool { return string(r) == string(q) })
			switch {
			case verb == "attach" && i < 0:
				return append(list, q), nil
			case verb == "detach" && i >= 0:
				return slices.Delete(list, i, i+1), nil
			}
			return nil, fmt.Errorf("%s %s: not possible", verb, arn)
		})
	case "put", "delete":
		pol := flags["--policy-name"]
		return edit(db, table, "inline_policies", name, func(list []json.RawMessage) ([]json.RawMessage, error) {
			i := slices.IndexFunc(list, func(r json.RawMessage) bool {
				var p struct{ PolicyName string }
				json.Unmarshal(r, &p)
				return p.PolicyName == pol
			})
			if verb == "delete" {
				if i < 0 {
					return nil, fmt.Errorf("NoSuchEntity: inline policy %s", pol)
				}
				return slices.Delete(list, i, i+1), nil
			}
			entry, _ := json.Marshal(map[string]any{"PolicyName": pol, "PolicyDocument": json.RawMessage(flags["--policy-document"])})
			if i < 0 {
				list = append(list, entry)
			} else {
				list[i] = entry
			}
			if n := inlineSize(list); n > inlineLimit[kind] {
				return nil, fmt.Errorf("LimitExceeded: %d characters of inline policies on %s %s, the most is %d", n, kind, name, inlineLimit[kind])
			}
			return list, nil
		})
	}
	return fmt.Errorf("unknown command %s", op)
}

// inlineLimit is the most characters that all inline policies of one user, role
// or group may have together, without white space:
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html
var inlineLimit = map[string]int{"user": 2048, "role": 10240, "group": 5120}

func inlineSize(list []json.RawMessage) int {
	n := 0
	for _, r := range list {
		var p struct{ PolicyDocument json.RawMessage }
		json.Unmarshal(r, &p)
		n += len(strings.Join(strings.Fields(string(p.PolicyDocument)), ""))
	}
	return n
}

// edit rewrites one JSON-array column of the principal or group called name.
func edit(db *sql.DB, table, column, name string, change func([]json.RawMessage) ([]json.RawMessage, error)) error {
	var cur sql.NullString
	if err := db.QueryRow(`SELECT `+column+` FROM `+table+` WHERE name = ?`, name).Scan(&cur); err != nil {
		return fmt.Errorf("%s %s: %w", table, name, err)
	}
	var list []json.RawMessage
	if cur.Valid {
		if err := json.Unmarshal([]byte(cur.String), &list); err != nil {
			return err
		}
	}
	list, err := change(list)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(append([]json.RawMessage{}, list...))
	_, err = db.Exec(`UPDATE `+table+` SET `+column+` = ? WHERE name = ?`, string(b), name)
	return err
}

// one fails unless the statement changed exactly one row.
func one(r sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return fmt.Errorf("changed %d rows, want 1", n)
	}
	return nil
}
