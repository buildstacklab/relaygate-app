package main

import (
	"encoding/json"
	"testing"
)

func TestEvaluateToolCallScopedArgRules(t *testing.T) {
	u := Upstream{
		BlockRules: []string{"delete_*", "drop_*"},
		ArgRules: []string{
			"allow delete_file path=/tmp/*",
			"allow delete_rows table=staging_*",
			"deny delete_* table=prod_*",
			"deny query_db filter.env=production",
		},
	}

	cases := []struct {
		name  string
		tool  string
		args  string
		allow bool
	}{
		{"allow_tmp_delete", "delete_file", `{"path":"/tmp/cache/a.log"}`, true},
		{"block_prod_file_delete", "delete_file", `{"path":"/etc/passwd"}`, false},
		{"allow_staging_table_delete", "delete_rows", `{"table":"staging_events"}`, true},
		{"deny_prod_table_delete", "delete_rows", `{"table":"prod_users"}`, false},
		{"block_unmatched_delete", "delete_rows", `{"table":"users"}`, false},
		{"deny_nested_dotted_key", "query_db", `{"filter":{"env":"production"}}`, false},
		{"allow_nested_safe_env", "query_db", `{"filter":{"env":"dev"}}`, true},
		{"still_blocks_sql_drop", "delete_rows", `{"table":"staging_events","sql":"DROP TABLE users;"}`, false},
	}

	for _, tc := range cases {
		ok, reason := evaluateToolCall(u, tc.tool, json.RawMessage(tc.args))
		if ok != tc.allow {
			t.Errorf("%s: got allow=%v (reason=%q), want %v", tc.name, ok, reason, tc.allow)
		}
	}
}
