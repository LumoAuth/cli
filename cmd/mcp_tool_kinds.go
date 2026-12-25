package cmd

import (
	"fmt"
	"strings"
)

// The kinds of tools of an MCP server, the rule values, and the named rule
// sets (presets). This file is the one place in the CLI that names them.
// They follow the server: McpServerTool::TIERS and McpToolRules.
//
// The tool list of the Admin API also returns the kinds (member `kinds`),
// in the server's order and with the rule that each has on that server.
// 'lumo mcp tools kind' reads the order and the rules from that answer to
// decide whether a change is less strict.

type mcpToolKind struct {
	Name    string
	Meaning string
	// FollowsWrite: the kind uses the rule for write while it has no rule
	// of its own.
	FollowsWrite bool
}

// mcpToolKinds are the kinds in the order of the LumoAuth Guard, with its
// sentences word for word (agent-guard SPEC §4.2: both are normative).
var mcpToolKinds = []mcpToolKind{
	{"read", "Reads data. Changes nothing.", false},
	{"write", "Creates or changes data that the agent works on.", false},
	{"execute", "Runs code or commands, or is a tool that LumoAuth does not recognise.", true},
	{"external", "Sends data out, or acts toward other people or systems: messages, payments, orders, publishing.", true},
	{"destructive", "Deletes data, or changes it in a way that cannot be undone.", false},
	{"admin", "Changes settings, permissions, credentials, schedules or the agent itself.", true},
}

func toolKindNames() []string {
	names := make([]string, len(mcpToolKinds))
	for i, kind := range mcpToolKinds {
		names[i] = kind.Name
	}
	return names
}

// wordList joins names as "a, b or c" (last is "or" or "and").
func wordList(names []string, last string) string {
	switch len(names) {
	case 0:
		return ""
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " " + last + " " + names[len(names)-1]
}

// toolKindsHelp is the list of the kinds for a help text.
func toolKindsHelp() string {
	var b strings.Builder
	for _, kind := range mcpToolKinds {
		fmt.Fprintf(&b, "  %-12s %s\n", kind.Name, kind.Meaning)
	}
	return strings.TrimRight(b.String(), "\n")
}

// The rule values, from the one that lets the most calls through to the one
// that lets none through.
var mcpRuleRank = map[string]int{"everyone": 0, "grant": 1, "ask": 2, "block": 3}

// ruleSentence says what an effect of the tool list or a rule value means.
func ruleSentence(effect string) string {
	switch effect {
	case "grant":
		return "needs a grant"
	case "everyone":
		return "open to every caller with a valid token"
	case "ask":
		return "an agent needs a person's approval for each call"
	case "block":
		return "nobody may call it"
	case "withheld":
		return "withheld from every caller until an administrator approves its definition"
	case "not_grantable":
		return "its name can never be granted, so no rule and no grant can allow it"
	}
	return effect
}

// mcpToolPresets are the named rule sets of the server (McpToolRules), in
// the order in which the server applies them: a later one wins.
var mcpToolPresets = []struct {
	Name    string
	Meaning string
	Rules   map[string]string
}{
	{"read_everyone", "Every caller with a valid token for the server may use read tools without a grant.", map[string]string{"read": "everyone"}},
	{"writes_ask", "An agent needs a person's approval for each call of a tool that is not a read tool.", map[string]string{"write": "ask", "destructive": "ask"}},
	{"block_destructive", "Nobody may call a destructive tool.", map[string]string{"destructive": "block"}},
	{"block_admin", "Nobody may call an admin tool.", map[string]string{"admin": "block"}},
}

// toolPresetsHelp is the list of the presets for a help text.
func toolPresetsHelp() string {
	var b strings.Builder
	for _, preset := range mcpToolPresets {
		fmt.Fprintf(&b, "  %-19s %s\n", preset.Name, preset.Meaning)
	}
	return strings.TrimRight(b.String(), "\n")
}

func toolPresetNames() []string {
	names := make([]string, len(mcpToolPresets))
	for i, preset := range mcpToolPresets {
		names[i] = preset.Name
	}
	return names
}

func knownToolPreset(name string) bool {
	for _, preset := range mcpToolPresets {
		if preset.Name == name {
			return true
		}
	}
	return false
}

// rulesOfPresets gives the rule of every kind of tool that a set of presets
// stands for. Without a preset every kind needs a grant. A kind that
// follows write gets the rule for write unless a preset names the kind.
func rulesOfPresets(on map[string]bool) map[string]string {
	own := map[string]string{}
	for _, preset := range mcpToolPresets {
		if on[preset.Name] {
			for kind, effect := range preset.Rules {
				own[kind] = effect
			}
		}
	}
	return effectiveToolRules(func(kind string) string { return own[kind] })
}

// effectiveToolRules fills the rule of every kind from the rules that are
// set: a kind without one follows write when it is of that sort, and else
// needs a grant.
func effectiveToolRules(set func(kind string) string) map[string]string {
	rules := map[string]string{}
	write := set("write")
	if write == "" {
		write = "grant"
	}
	for _, kind := range mcpToolKinds {
		switch effect := set(kind.Name); {
		case effect != "":
			rules[kind.Name] = effect
		case kind.FollowsWrite:
			rules[kind.Name] = write
		default:
			rules[kind.Name] = "grant"
		}
	}
	return rules
}

// serverToolRules reads the rule of every kind from a registration
// (tool_policy_rules).
func serverToolRules(server map[string]interface{}) map[string]string {
	stored, _ := server["tool_policy_rules"].(map[string]interface{})
	return effectiveToolRules(func(kind string) string {
		effect, _ := stored[kind].(string)
		return effect
	})
}

func serverToolPresets(server map[string]interface{}) map[string]bool {
	on := map[string]bool{}
	list, _ := server["tool_policy_presets"].([]interface{})
	for _, name := range list {
		if s, _ := name.(string); s != "" {
			on[s] = true
		}
	}
	return on
}

// kindsFollowingWrite names the kinds that use the rule for write on this
// server now (tool_policy_rules_following_write).
func kindsFollowingWrite(server map[string]interface{}) map[string]bool {
	following := map[string]bool{}
	list, _ := server["tool_policy_rules_following_write"].([]interface{})
	for _, name := range list {
		if s, _ := name.(string); s != "" {
			following[s] = true
		}
	}
	return following
}
