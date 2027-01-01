package main

import (
	"encoding/json"
	"fmt"
	"path"
	"strings"
)

// lookupArgPath fetches a top-level or dot-separated key from a JSON object.
func lookupArgPath(m map[string]any, keyPath string) (string, bool) {
	parts := strings.Split(keyPath, ".")
	var cur any = m
	for _, p := range parts {
		obj, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		v, exists := obj[p]
		if !exists {
			return "", false
		}
		cur = v
	}
	return fmt.Sprint(cur), true
}

// matchArgGlob performs wildcard matching that supports '*' across '/'.
func matchArgGlob(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, "*") && !strings.Contains(strings.TrimSuffix(pattern, "*"), "*") {
		return strings.HasPrefix(value, strings.TrimSuffix(pattern, "*"))
	}
	ok, err := path.Match(pattern, value)
	return err == nil && ok
}

// checkScopedArgRules evaluates rules of the form:
//
//	allow <tool_glob> <arg_key>=<value_glob>
//	deny  <tool_glob> <arg_key>=<value_glob>
//
// Deny rules take precedence. When an allow rule matches, it returns
// (matched=true, allowed=true) so it can override tool-name block_rules.
func checkScopedArgRules(tool string, rawArgs json.RawMessage, rules []string) (matched bool, allowed bool, reason string) {
	if len(rules) == 0 || len(rawArgs) == 0 {
		return false, false, ""
	}
	var argMap map[string]any
	if err := json.Unmarshal(rawArgs, &argMap); err != nil || len(argMap) == 0 {
		return false, false, ""
	}

	allowHit := ""
	for _, raw := range rules {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			continue
		}
		action := strings.ToLower(fields[0])
		toolPat := fields[1]
		eqIdx := strings.IndexByte(fields[2], '=')
		if eqIdx <= 0 {
			continue
		}
		argKey := fields[2][:eqIdx]
		valPat := fields[2][eqIdx+1:]

		if !matchToolRule(toolPat, tool) {
			continue
		}
		val, ok := lookupArgPath(argMap, argKey)
		if !ok {
			continue
		}
		if !matchArgGlob(valPat, val) {
			continue
		}
		if action == "deny" {
			return true, false, "arg_rule:" + line
		}
		if action == "allow" && allowHit == "" {
			allowHit = "arg_rule:" + line
		}
	}
	if allowHit != "" {
		return true, true, allowHit
	}
	return false, false, ""
}

// evaluateToolCall applies scoped arg_rules, tool-name block/allow rules,
// and always-on dangerous SQL/shell argument scanning.
func evaluateToolCall(u Upstream, tool string, rawArgs json.RawMessage) (bool, string) {
	matched, scopedAllowed, scopedReason := checkScopedArgRules(tool, rawArgs, u.ArgRules)
	if matched && !scopedAllowed {
		return false, scopedReason
	}
	if !(matched && scopedAllowed) {
		if ok, reason := checkToolPolicy(u, tool); !ok {
			return false, reason
		}
	}
	return checkArgumentsPolicy(rawArgs)
}
