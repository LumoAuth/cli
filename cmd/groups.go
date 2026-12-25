package cmd

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

var groupsCmd = &cobra.Command{
	Use:     "groups",
	Aliases: []string{"group"},
	Short:   "Manage groups",
	Long:    "List, create, update, delete groups and manage their members and roles.",
}

var groupsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List all groups",
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		q := url.Values{}
		if v, _ := cmd.Flags().GetString("search"); v != "" {
			q.Set("search", v)
		}
		if v, _ := cmd.Flags().GetInt("page"); v > 0 {
			q.Set("page", fmt.Sprintf("%d", v))
		}
		if v, _ := cmd.Flags().GetInt("limit"); v > 0 {
			q.Set("limit", fmt.Sprintf("%d", v))
		}

		resp, err := c.Get("/groups", q)
		if err != nil {
			return err
		}

		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}

		var result struct {
			Data []struct {
				ID          interface{} `json:"id"`
				Name        string      `json:"name"`
				Slug        string      `json:"slug"`
				Description string      `json:"description"`
				MemberCount int         `json:"memberCount"`
			} `json:"data"`
			Meta struct {
				Total      int `json:"total"`
				Page       int `json:"page"`
				TotalPages int `json:"totalPages"`
			} `json:"meta"`
		}
		json.Unmarshal(resp, &result)

		rows := make([][]string, len(result.Data))
		for i, g := range result.Data {
			rows[i] = []string{
				fmt.Sprintf("%v", g.ID),
				g.Name,
				g.Slug,
				truncate(g.Description, 40),
				fmt.Sprintf("%d", g.MemberCount),
			}
		}
		p.PrintTable([]string{"ID", "Name", "Slug", "Description", "Members"}, rows)
		p.PrintPagination(result.Meta.Total, result.Meta.Page, result.Meta.TotalPages)
		return nil
	},
}

var groupsGetCmd = &cobra.Command{
	Use:   "get <group-id-or-slug>",
	Short: "Get group details",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		resp, err := c.Get(fmt.Sprintf("/groups/%s", args[0]), nil)
		if err != nil {
			return err
		}
		p.PrintResult(json.RawMessage(resp))
		return nil
	},
}

var groupsCreateCmd = &cobra.Command{
	Use:   "create",
	Short: "Create a new group",
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		name, _ := cmd.Flags().GetString("name")
		if name == "" {
			return fmt.Errorf("--name is required")
		}

		body := map[string]interface{}{"name": name}
		if v, _ := cmd.Flags().GetString("description"); v != "" {
			body["description"] = v
		}

		resp, err := c.Post("/groups", body)
		if err != nil {
			return err
		}

		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		p.PrintSuccess(fmt.Sprintf("Group '%s' created", name))
		return nil
	},
}

var groupsUpdateCmd = &cobra.Command{
	Use:   "update <group-id>",
	Short: "Update a group",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		body := map[string]interface{}{}
		if v, _ := cmd.Flags().GetString("name"); v != "" {
			body["name"] = v
		}
		if v, _ := cmd.Flags().GetString("description"); v != "" {
			body["description"] = v
		}
		if len(body) == 0 {
			return fmt.Errorf("no fields to update")
		}

		resp, err := c.Patch(fmt.Sprintf("/groups/%s", args[0]), body)
		if err != nil {
			return err
		}

		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		p.PrintSuccess("Group updated")
		return nil
	},
}

var groupsDeleteCmd = &cobra.Command{
	Use:   "delete <group-id>",
	Short: "Delete a group",
	Long: `Delete a group. Its members lose the roles that the group gave them.

The command asks for confirmation on a terminal and needs --yes in a script.`,
	Example: `  lumo groups delete "$(lumo groups list -o json | jq -r '.data[] | select(.name == "Old team") | .id')"`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		ok, err := confirmDelete(cmd, c, "group", args[0], fmt.Sprintf("/groups/%s", args[0]), "name", "slug")
		if err != nil || !ok {
			return err
		}
		resp, err := c.Delete(fmt.Sprintf("/groups/%s", args[0]))
		if err != nil {
			return err
		}

		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		p.PrintSuccess("Group deleted")
		return nil
	},
}

// ── Members sub-command ──────────────────────────────────────────────

var groupsMembersCmd = &cobra.Command{
	Use:   "members",
	Short: "Manage group members",
}

var groupsMembersListCmd = &cobra.Command{
	Use:   "list <group-id>",
	Short: "List members of a group",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		resp, err := c.Get(fmt.Sprintf("/groups/%s/members", args[0]), nil)
		if err != nil {
			return err
		}
		p.PrintResult(json.RawMessage(resp))
		return nil
	},
}

var groupsMembersAddCmd = &cobra.Command{
	Use:   "add <group-id>",
	Short: "Add members to a group",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		users, _ := cmd.Flags().GetStringSlice("users")
		if len(users) == 0 {
			return fmt.Errorf("--users is required")
		}

		resp, err := c.Post(fmt.Sprintf("/groups/%s/members", args[0]), map[string]interface{}{"users": users})
		if err != nil {
			return err
		}

		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		p.PrintSuccess(fmt.Sprintf("Added %s to group", strings.Join(users, ", ")))
		return nil
	},
}

var groupsMembersRemoveCmd = &cobra.Command{
	Use:   "remove <group-id>",
	Short: "Remove members from a group",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		users, _ := cmd.Flags().GetStringSlice("users")
		if len(users) == 0 {
			return fmt.Errorf("--users is required")
		}

		// The API removes one member per call: DELETE /groups/{id}/members/{user},
		// where {user} is a user ID or an email address.
		removed := make([]string, 0, len(users))
		for _, u := range users {
			u = strings.TrimSpace(u)
			if u == "" {
				continue
			}
			if _, err := c.Delete(fmt.Sprintf("/groups/%s/members/%s", url.PathEscape(args[0]), url.PathEscape(u))); err != nil {
				if len(removed) > 0 {
					p.PrintNote(fmt.Sprintf("Removed before the error: %s", strings.Join(removed, ", ")))
				}
				return fmt.Errorf("removing %s: %w", u, err)
			}
			removed = append(removed, u)
		}

		if !p.IsTable() {
			p.PrintResult(map[string]interface{}{"status": "success", "removed": removed})
			return nil
		}
		p.PrintSuccess(fmt.Sprintf("Removed %s from group", strings.Join(removed, ", ")))
		return nil
	},
}

// ── Roles sub-command ────────────────────────────────────────────────

var groupsRolesCmd = &cobra.Command{
	Use:   "roles",
	Short: "Manage the roles of a group",
	Long: `List, set, add and remove the roles of a group. Every member of the group
holds the group's roles.

You can give a group only a role of this organization whose permissions you
may grant; otherwise the server answers 403 and changes nothing. A role that
opens the admin portal makes every active member who is not an administrator
yet take an admin seat.`,
}

var groupsRolesGetCmd = &cobra.Command{
	Use:     "get <group-id-or-slug>",
	Aliases: []string{"list"},
	Short:   "List the roles of a group",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		resp, err := c.Get(fmt.Sprintf("/groups/%s/roles", url.PathEscape(args[0])), nil)
		if err != nil {
			return err
		}
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		var result struct {
			Data []struct {
				ID   interface{} `json:"id"`
				Name string      `json:"name"`
				Slug string      `json:"slug"`
				Desc string      `json:"description"`
			} `json:"data"`
		}
		if err := json.Unmarshal(resp, &result); err != nil {
			return fmt.Errorf("unexpected response: %w", err)
		}
		rows := make([][]string, len(result.Data))
		for i, r := range result.Data {
			rows[i] = []string{fmt.Sprintf("%v", r.ID), r.Name, r.Slug, truncate(r.Desc, 40)}
		}
		p.PrintTable([]string{"ID", "Name", "Slug", "Description"}, rows)
		return nil
	},
}

var groupsRolesSetCmd = &cobra.Command{
	Use:   "set <group-id-or-slug>",
	Short: "Set the roles of a group (replaces the existing roles)",
	Long: `Set the roles of a group to the role slugs given with --roles. Roles that the
group has and that are not in the list are removed, except roles that you
could not grant: those stay on the group.`,
	Example: `  lumo groups roles set finance --roles invoice-approver,report-viewer`,
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		roles, _ := cmd.Flags().GetStringSlice("roles")
		if len(roles) == 0 {
			return fmt.Errorf("--roles is required (comma-separated role slugs); to remove a role use 'lumo groups roles remove'")
		}
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		resp, err := c.Put(fmt.Sprintf("/groups/%s/roles", url.PathEscape(args[0])), map[string]interface{}{"roles": roles})
		if err != nil {
			return err
		}
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		p.PrintSuccess(fmt.Sprintf("Group roles set: %s", strings.Join(roles, ", ")))
		return nil
	},
}

var groupsRolesAddCmd = &cobra.Command{
	Use:     "add <group-id-or-slug> <role-id-or-slug>",
	Short:   "Give a group one more role",
	Example: `  lumo groups roles add finance invoice-approver`,
	Args:    cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		roleID, err := resolveRoleID(func(slug string) (json.RawMessage, error) {
			return c.Get(fmt.Sprintf("/roles/%s", url.PathEscape(slug)), nil)
		}, args[1])
		if err != nil {
			return err
		}
		resp, err := c.Post(fmt.Sprintf("/groups/%s/roles", url.PathEscape(args[0])), map[string]interface{}{"roleId": roleID})
		if err != nil {
			return err
		}
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		p.PrintSuccess(fmt.Sprintf("Role %s added to group %s", args[1], args[0]))
		return nil
	},
}

var groupsRolesRemoveCmd = &cobra.Command{
	Use:     "remove <group-id-or-slug> <role-id-or-slug>",
	Short:   "Remove a role from a group",
	Example: `  lumo groups roles remove finance invoice-approver`,
	Args:    cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		c, err := getClient()
		if err != nil {
			return err
		}
		p := getPrinter()

		roleID, err := resolveRoleID(func(slug string) (json.RawMessage, error) {
			return c.Get(fmt.Sprintf("/roles/%s", url.PathEscape(slug)), nil)
		}, args[1])
		if err != nil {
			return err
		}
		resp, err := c.Delete(fmt.Sprintf("/groups/%s/roles/%d", url.PathEscape(args[0]), roleID))
		if err != nil {
			return err
		}
		if !p.IsTable() {
			p.PrintResult(json.RawMessage(resp))
			return nil
		}
		p.PrintSuccess(fmt.Sprintf("Role %s removed from group %s", args[1], args[0]))
		return nil
	},
}

// resolveRoleID returns the numeric id of a role given by id or slug. The
// API adds and removes a group role by id only.
func resolveRoleID(getRole func(slug string) (json.RawMessage, error), ref string) (int, error) {
	if id, err := strconv.Atoi(ref); err == nil && id > 0 {
		return id, nil
	}
	resp, err := getRole(ref)
	if err != nil {
		return 0, fmt.Errorf("role %s: %w", ref, err)
	}
	var role struct {
		Data struct {
			ID json.Number `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp, &role); err != nil {
		return 0, fmt.Errorf("role %s: unexpected response: %w", ref, err)
	}
	id, err := strconv.Atoi(role.Data.ID.String())
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("role %s: the server returned no numeric id", ref)
	}
	return id, nil
}

func init() {
	addYesFlag(groupsDeleteCmd, "Delete the group")
	groupsListCmd.Flags().String("search", "", "Search by name")
	groupsListCmd.Flags().Int("page", 1, "Page number")
	groupsListCmd.Flags().Int("limit", 25, "Results per page")

	groupsCreateCmd.Flags().String("name", "", "Group name (required)")
	groupsCreateCmd.Flags().String("description", "", "Group description")

	groupsUpdateCmd.Flags().String("name", "", "Group name")
	groupsUpdateCmd.Flags().String("description", "", "Group description")

	groupsMembersAddCmd.Flags().StringSlice("users", nil, "User IDs or emails to add")
	groupsMembersRemoveCmd.Flags().StringSlice("users", nil, "User IDs or emails to remove")

	groupsRolesSetCmd.Flags().StringSlice("roles", nil, "Role slugs (comma-separated); replaces the group's roles")

	groupsMembersCmd.AddCommand(groupsMembersListCmd, groupsMembersAddCmd, groupsMembersRemoveCmd)
	groupsRolesCmd.AddCommand(groupsRolesGetCmd, groupsRolesSetCmd, groupsRolesAddCmd, groupsRolesRemoveCmd)
	groupsCmd.AddCommand(groupsListCmd, groupsGetCmd, groupsCreateCmd, groupsUpdateCmd, groupsDeleteCmd, groupsMembersCmd, groupsRolesCmd)
	rootCmd.AddCommand(groupsCmd)
}
