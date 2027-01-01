package cmd

import (
	"strings"
	"testing"
)

// `lumo --help` starts with the commands for agents and tools, then people
// and applications, then the organization, then the tool itself. A new
// top-level command must be given a group in commandGroupOf.
func TestEveryTopLevelCommandHasAHelpGroup(t *testing.T) {
	groupCommands()
	rootCmd.InitDefaultHelpCmd()
	known := map[string]bool{}
	for _, g := range commandGroups {
		known[g.ID] = true
	}
	for _, c := range rootCmd.Commands() {
		if !known[c.GroupID] {
			t.Errorf("the command %q has no help group: add it to commandGroupOf in root.go", c.Name())
		}
	}
	for name := range commandGroupOf {
		if found, _, err := rootCmd.Find([]string{name}); err != nil || found == rootCmd {
			t.Errorf("commandGroupOf names %q, which is not a command", name)
		}
	}
}

func TestHelpListsAgentsAndToolsFirst(t *testing.T) {
	groupCommands()
	rootCmd.InitDefaultHelpCmd()
	usage := rootCmd.UsageString()
	titles := []string{"Agents and tools:", "People and applications:", "Organization:", "This tool:"}
	last := -1
	for _, title := range titles {
		at := strings.Index(usage, "\n"+title+"\n")
		if at < 0 {
			t.Fatalf("the help lacks the group %q:\n%s", title, usage)
		}
		if at < last {
			t.Errorf("the group %q is out of order:\n%s", title, usage)
		}
		last = at
	}
	if strings.Contains(usage, "Additional Commands:") || strings.Contains(usage, "Available Commands:") {
		t.Errorf("every command belongs to a group:\n%s", usage)
	}
	section := func(title, next string) string {
		from := strings.Index(usage, "\n"+title+"\n")
		to := len(usage)
		if next != "" {
			to = strings.Index(usage, "\n"+next+"\n")
		}
		return usage[from:to]
	}
	first := section(titles[0], titles[1])
	for _, name := range []string{"agents", "mcp", "approvals", "limits", "records", "next", "attention", "tether", "init"} {
		if !strings.Contains(first, "\n  "+name+" ") {
			t.Errorf("%q must be in the first group:\n%s", name, first)
		}
	}
	if strings.Contains(first, "\n  users ") || strings.Contains(first, "\n  login ") {
		t.Errorf("the first group holds only the commands for agents and tools:\n%s", first)
	}
	if people := section(titles[1], titles[2]); !strings.Contains(people, "\n  users ") || !strings.Contains(people, "\n  apps ") {
		t.Errorf("users and apps belong to the second group:\n%s", people)
	}
	if org := section(titles[2], titles[3]); !strings.Contains(org, "\n  sandbox ") || strings.Contains(org, "\n  dev ") {
		t.Errorf("the organization group lists sandbox, and never the hidden name dev:\n%s", org)
	}
	if tool := section(titles[3], ""); !strings.Contains(tool, "\n  login ") || !strings.Contains(tool, "\n  completion ") || !strings.Contains(tool, "\n  help ") {
		t.Errorf("login, completion and help belong to the last group:\n%s", tool)
	}
}
