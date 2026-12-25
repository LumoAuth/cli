package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/lumoauth/cli/internal/client"
	"github.com/spf13/cobra"
)

// confirmDelete asks before a deletion that cannot be undone.
//
// On a terminal it reads the object first, so that the question names it
// (a wrong id is then noticed before anything is gone), and prompts. Without
// a terminal it refuses unless --yes was given: a script must say that it
// means the deletion. With --yes nothing is read and nothing is asked.
//
// lookupPath is the Admin API path of the object, and nameKeys are the
// members that name it, in the order of preference. It returns false when
// the person said no.
func confirmDelete(cmd *cobra.Command, c *client.Client, kind, id, lookupPath string, nameKeys ...string) (bool, error) {
	if yes, _ := cmd.Flags().GetBool("yes"); yes {
		return true, nil
	}
	if !isInteractive() {
		return false, fmt.Errorf("refusing to delete %s %s without confirmation; re-run with --yes", kind, id)
	}
	label := id
	if lookupPath != "" {
		resp, err := c.Get(lookupPath, nil)
		var apiErr *client.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == 404 {
			return false, err
		}
		if err == nil {
			obj, _ := dataObject(resp)
			if len(obj) == 0 {
				_ = json.Unmarshal(resp, &obj)
			}
			for _, key := range nameKeys {
				if name := cell(obj, key); name != "-" {
					shown, _ := visibleText(name, false)
					label = fmt.Sprintf("%s (%s)", id, shown)
					break
				}
			}
		}
	}
	if !isYes(promptString(fmt.Sprintf("Delete %s %s? This cannot be undone. [y/N]: ", kind, label))) {
		fmt.Fprintln(os.Stderr, "Aborted. Nothing was deleted.")
		return false, nil
	}
	return true, nil
}
