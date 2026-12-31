package iam

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/sufield/stave/pkg/stave"
)

// warned: Before says that the earlier fixes may leave no room.
func warned(fix Fix) bool { return hasStep(fix, "earlier fixes", "") }

// filled is an inline policy of n characters, with white space that AWS doesn't count.
func filled(n int) string {
	doc := func(fill string) string { return policy(allow("arn:aws:s3:::"+fill, "s3:GetObject")) }
	s := doc(strings.Repeat("x", n-len(doc(""))))
	return strings.ReplaceAll(s, ",", " ,\n\t")
}

// A Deny is given if it fits beside the inline policies that the user or role
// has, to the last character. One character more, and there is no fix.
func TestDenyFits(t *testing.T) {
	for _, c := range []struct {
		principal, kind, name, limit string
		most                         int
	}{
		{user, "user", "privesc4-CreateAccessKey-user", "2,048", 2048},
		{labRole, "role", "privesc4-CreateAccessKey-role", "10,240", 10240},
	} {
		t.Run(c.kind, func(t *testing.T) {
			t.Parallel()
			wild := setPolicy(policy(allow("*", "iam:Create*")))
			size := len(document(t, remedy(t, snapshot(t, wild), finding(c.principal, control))))

			db := snapshot(t, wild, inline(c.kind, c.name, "big", filled(c.most-size)))
			if fix := fixed(t, db, c.principal, control); warned(fix) || !hasCommand(fix, `"Effect":"Deny"`) {
				t.Errorf("it fits exactly, so want a Deny and no warning: %+v", fix)
			}

			db = snapshot(t, wild, inline(c.kind, c.name, "big", filled(c.most-size+1)))
			fix := remedy(t, db, finding(c.principal, control))
			record(t, finding(c.principal, control), fix, nil) // nothing else is filled in
			if want := "Fix this one by hand: the Deny doesn't fit in this " + c.kind + "'s inline policies"; fix.NoFix != want {
				t.Errorf("one character too many: got %q, want %q", fix.NoFix, want)
			}
			n := c.most - size + 1
			has := fmt.Sprint(n)
			if n > 999 {
				has = fmt.Sprintf("%d,%03d", n/1000, n%1000)
			}
			want := fmt.Sprintf("the inline policies of this %s have %s characters, and the Deny needs %d more: AWS allows %s in all, not counting white space, and would refuse the command. "+
				"Instead, remove or narrow what allows iam:CreateAccessKey: policy %s", c.kind, has, size, c.limit, labPol)
			if fix.Details != want {
				t.Errorf("Details\n got %s\nwant %s", fix.Details, want)
			}
		})
	}
}

// 40 roles in one Deny are too many for a user, not for a role.
func TestDenyOfManyRoles(t *testing.T) {
	edits := setPolicy(policy(allow("*", "sts:*")))
	for i := range 40 {
		name := fmt.Sprintf("a-role-with-full-access-%02d", i)
		edits = append(edits, anyone(account+"role/"+name, name)...)
	}
	fix := remedy(t, snapshot(t, edits), finding(user, assume))
	if fix.NoFix != "Fix this one by hand: the Deny doesn't fit in this user's inline policies" ||
		!strings.HasPrefix(fix.Details, "the inline policies of this user have 0 characters, and the Deny needs ") || !strings.HasSuffix(fix.Details, "sts:AssumeRole: policy "+labPol) {
		t.Errorf("a user: %+v", fix)
	}
	// one role that trusts the user by itself: its trust policy has to change too
	direct := account + "role/a-role-with-full-access-07"
	db := snapshot(t, edits, q(`UPDATE iam_role SET assume_role_policy = ? WHERE arn = ?`, policy(`{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"`+user+`"}}`), direct))
	if fix := remedy(t, db, finding(user, assume)); !strings.Contains(fix.Details, labPol) || strings.Count(fix.Details, "policy trust:") != 1 || !strings.Contains(fix.Details, "policy trust:"+direct) {
		t.Errorf("a role that trusts the user: %+v", fix)
	}
	if fix := fixed(t, snapshot(t, edits), labRole, assume); warned(fix) || strings.Count(fix.Commands[0], "a-role-with-full-access-") != 40 {
		t.Errorf("a role: want one Deny on all 40: %+v", fix)
	}
}

// The details name each policy that allows the action, also one that a fix would edit.
func TestNoRoomNamesPolicies(t *testing.T) {
	db := snapshot(t, setPolicy(policy(allow("*", "iam:Create*"))), inline("user", "privesc4-CreateAccessKey-user", "keys", keysAnd),
		inline("user", "privesc4-CreateAccessKey-user", "big", filled(1900)))
	fix := remedy(t, db, finding(user, control))
	if !strings.Contains(fix.Details, labPol) || !strings.Contains(fix.Details, "inline:"+user+":keys") || strings.Contains(fix.Details, ":big") {
		t.Errorf("want the two policies that allow it: %+v", fix)
	}
}

// Denies that fit alone, but not together, each keep their command. From the first
// that may not fit, Before says so; what another principal gets doesn't count, nor
// does the same finding twice.
func TestEarlierFixesInTheSameCall(t *testing.T) {
	user, labRole := account+"user/me", account+"role/me"
	db := snapshot(t, accountOf("user", []string{allow("*", "iam:*")}), add("role", "me", policy(allow("*", "iam:*"))))
	all, _ := evident(t, db)
	of := func(principal string) []stave.Finding {
		return slices.DeleteFunc(slices.Clone(all), func(f stave.Finding) bool { return string(f.AssetID) != principal })
	}
	users, roles := of(user), of(labRole)
	var mixed []stave.Finding // each user finding twice, then one of the role
	for i, f := range users {
		mixed = append(mixed, f, f)
		if i < len(roles) {
			mixed = append(mixed, roles[i])
		}
	}
	fixes, err := Remediate(t.Context(), db, mixed)
	if err != nil {
		t.Fatal(err)
	}
	sum, count, seen := len(policy(allow("*", "iam:*"), allow("*", list))), 0, map[string]bool{}
	for _, fix := range fixes {
		if fix.Principal == labRole {
			if warned(fix) {
				t.Errorf("a role has room for all: %+v", fix)
			}
			continue
		}
		if !seen[fix.Control] {
			seen[fix.Control] = true
			sum += len(document(t, fix))
			if warned(fix) {
				count++
			}
		}
		if warned(fix) != (sum > 2048) {
			t.Errorf("%s: warned %v at %d characters", fix.Control, warned(fix), sum)
		}
		if warned(fix) {
			checkWording(t, fix)
		}
		if alone := remedy(t, db, finding(user, fix.Control)); warned(alone) || !slices.Equal(alone.Commands, fix.Commands) {
			t.Errorf("%s alone: want the same command and no warning: %+v", fix.Control, alone)
		}
	}
	if t.Logf("%d findings, %d with a warning", len(users), count); len(users) != 20 || count == 0 {
		t.Errorf("want 20 findings, some with a warning")
	}
}
