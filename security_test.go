package main

import (
	"encoding/json"
	"testing"
)

func TestCheckArgumentsPolicy(t *testing.T) {
	cases := []struct {
		name  string
		args  string
		allow bool
	}{
		{"safe_select", `{"query":"SELECT id, name FROM users LIMIT 10"}`, true},
		{"drop_table", `{"query":"DROP TABLE users;"}`, false},
		{"truncate", `{"query":"TRUNCATE TABLE sessions"}`, false},
		{"delete_from", `{"query":"DELETE FROM orders WHERE id = 1"}`, false},
		{"alter_table", `{"query":"ALTER TABLE users ADD COLUMN admin bool"}`, false},
		{"shell_rm_rf", `{"cmd":"rm -rf /var/data"}`, false},
		{"shell_sudo", `{"cmd":"sudo apt update"}`, false},
		{"safe_ls", `{"cmd":"ls -la /tmp"}`, true},
	}
	for _, tc := range cases {
		ok, reason := checkArgumentsPolicy(json.RawMessage(tc.args))
		if ok != tc.allow {
			t.Errorf("%s: got allow=%v (reason=%q), want allow=%v", tc.name, ok, reason, tc.allow)
		}
	}
}
