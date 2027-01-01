// Package starters turns a starter of the examples repository into a
// template of `lumo init`.
//
// Three templates of `lumo init` have ONE source: a folder under
// examples/starters. `go run ./scripts/sync-starters` copies them into
// cmd/templates/init, and a test in cmd fails when the copy and the source
// differ. Both use Build, so there is one rule for what the copy holds.
package starters

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Starter names one synced template and its source folder.
type Starter struct {
	// Template is the name after `lumo init --framework`, and the folder
	// under cmd/templates/init.
	Template string
	// Source is the folder under examples/starters.
	Source string
}

// Synced lists the templates that are copied from the examples repository.
var Synced = []Starter{
	{Template: "next-agent", Source: "nextjs-agent"},
	{Template: "mcp-ts", Source: "typescript-mcp-server"},
	{Template: "mcp-python", Source: "fastmcp-server"},
}

// ExamplesSite is where the examples repository is published. A link of a
// README that leaves the starter's folder is rewritten to this site.
const ExamplesSite = "https://examples.lumoauth.dev"

// The placeholders that `lumo init` fills in (cmd/init.go).
const (
	placeholderOrg     = "__LUMO_ORG_ID__"
	placeholderBaseURL = "__LUMO_BASE_URL__"
)

// envPlaceholders maps a variable of the environment file to the placeholder
// that `lumo init` replaces with the organization or the address of
// LumoAuth. Every other variable keeps the value of the source.
var envPlaceholders = map[string]string{
	"LUMOAUTH_URL":                placeholderBaseURL,
	"LUMOAUTH_DOMAIN":             placeholderBaseURL,
	"NEXT_PUBLIC_LUMOAUTH_URL":    placeholderBaseURL,
	"NEXT_PUBLIC_LUMOAUTH_DOMAIN": placeholderBaseURL,
	"LUMOAUTH_ORG_ID":             placeholderOrg,
	"NEXT_PUBLIC_LUMOAUTH_ORG_ID": placeholderOrg,
}

// Folders and files of a working copy that are no part of a starter.
var (
	skippedDirs  = map[string]bool{"node_modules": true, ".next": true, ".venv": true, "venv": true, "dist": true, "build": true, "__pycache__": true, ".turbo": true, ".git": true, "vendor": true}
	skippedFiles = map[string]bool{
		// The catalog's description of the starter, for the examples site.
		"starter.json": true,
		// `lumo init` projects install the newest versions that package.json allows.
		"package-lock.json": true,
		// A person's own settings, which can hold secrets.
		".env": true, ".env.local": true,
		".DS_Store": true,
	}
	skippedSuffixes = []string{".log", ".pyc", ".tsbuildinfo"}
)

const envExample = ".env.example"

// Build returns the template of a starter: the path of each file below the
// template folder, and its content.
func Build(sourceDir, sourceName string) (map[string][]byte, error) {
	if info, err := os.Stat(sourceDir); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("%s is not a folder", sourceDir)
	}
	files := map[string][]byte{}
	err := filepath.WalkDir(sourceDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		name := d.Name()
		if d.IsDir() {
			if p != sourceDir && skippedDirs[name] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || skippedFiles[name] || strings.HasPrefix(name, ".env.") && strings.HasSuffix(name, ".local") {
			return nil
		}
		for _, suffix := range skippedSuffixes {
			if strings.HasSuffix(name, suffix) {
				return nil
			}
		}
		rel, err := filepath.Rel(sourceDir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if err := embeddable(rel); err != nil {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files[rel] = data
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%s holds no files", sourceDir)
	}

	// A real .gitignore in the template tree would apply to the CLI's own
	// repository. `lumo init` writes gitignore.tmpl as .gitignore.
	if data, ok := files[".gitignore"]; ok {
		files["gitignore.tmpl"] = data
		delete(files, ".gitignore")
	}

	if readme, ok := files["README.md"]; ok {
		files["README.md"] = []byte(rewriteReadme(string(readme), sourceName, files))
	}

	// The environment file: the organization and the address of LumoAuth
	// become placeholders, and the file is also written under the name that
	// the starter reads, so that a new project starts with both filled in.
	//
	// A starter whose setup step writes the environment file itself
	// (setupCommand) gets a file with those two settings only. The step adds
	// every other entry, and it never changes an entry that the file holds,
	// also one with an empty value: a copy of the whole example would keep
	// the step from filling in the client ID and the secret.
	if example, ok := files[envExample]; ok {
		filled := rewriteEnv(string(example))
		files[envExample] = []byte(filled)
		if namesSetupCommand(files) {
			target := ".env"
			if usesNext(files["package.json"]) {
				target = ".env.local"
			}
			if _, taken := files[target]; !taken {
				if known := knownEntries(filled); known != "" {
					files[target] = []byte(setupHint + known)
				}
			}
		} else if target := envTarget(sourceDir); target != "" {
			if _, taken := files[target]; !taken {
				files[target] = []byte(strings.Replace(filled, copyHint(target), "", 1))
			}
		}
	}
	return files, nil
}

// setupCommand is the setup step of a starter that writes its environment
// file itself. It reads the organization and the address of LumoAuth from
// that file when they are set there.
const setupCommand = "npx lumoauth init"

// setupHint starts the environment file of such a starter.
const setupHint = "# Written by `lumo init`: your organization and the address of LumoAuth.\n" +
	"# `" + setupCommand + "` adds the other entries. It keeps every entry that is set.\n"

// namesSetupCommand tells whether the starter's README or its environment
// example names the setup step.
func namesSetupCommand(files map[string][]byte) bool {
	return strings.Contains(string(files["README.md"]), setupCommand) || strings.Contains(string(files[envExample]), setupCommand)
}

// usesNext tells whether a package.json lists Next.js, which reads
// .env.local. The setup step uses the same rule for the file that it writes.
func usesNext(packageJSON []byte) bool {
	var manifest struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if json.Unmarshal(packageJSON, &manifest) != nil {
		return false
	}
	_, dep := manifest.Dependencies["next"]
	_, dev := manifest.DevDependencies["next"]
	return dep || dev
}

// knownEntries returns the lines of an environment file that `lumo init`
// fills in: the organization and the address of LumoAuth.
func knownEntries(filled string) string {
	var known strings.Builder
	for _, line := range strings.Split(filled, "\n") {
		line = strings.TrimRight(line, "\r")
		if m := envLine.FindStringSubmatch(line); m != nil && envPlaceholders[m[1]] != "" && m[2] == envPlaceholders[m[1]] {
			known.WriteString(line + "\n")
		}
	}
	return known.String()
}

// embeddable refuses the names that Go's embed or `lumo init` would treat in
// a special way. Such a starter needs a rule here before it can be synced.
func embeddable(rel string) error {
	base := path.Base(rel)
	switch {
	case base == ".gitignore" && rel != ".gitignore":
		return fmt.Errorf("%s: a .gitignore below the top folder is not supported", rel)
	case base == "go.mod" || base == "go.sum" || strings.HasSuffix(base, ".go"):
		return fmt.Errorf("%s: Go sources cannot be embedded as they are (see templates/init/go)", rel)
	case strings.HasSuffix(base, ".tmpl") || base == "gitignore":
		return fmt.Errorf("%s: `lumo init` gives this name a special meaning", rel)
	}
	return nil
}

var envLine = regexp.MustCompile(`^([A-Z][A-Z0-9_]*)=(.*)$`)

func rewriteEnv(content string) string {
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		m := envLine.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil {
			continue
		}
		if placeholder, ok := envPlaceholders[m[1]]; ok {
			lines[i] = m[1] + "=" + placeholder
		}
	}
	return strings.Join(lines, "\n")
}

// copyHint is the first line of an example file that tells the reader to
// copy it. The copy itself does not carry the line.
func copyHint(target string) string {
	return "# Copy this file to " + target + " and fill in the values from your LumoAuth organization.\n"
}

var copyEnv = regexp.MustCompile(`cp \.env\.example (\.env(?:\.[a-z]+)?)\b`)

// envTarget reads from the starter's own instructions (the run command of
// starter.json, else the README) which file the environment example is
// copied to: .env or .env.local.
func envTarget(sourceDir string) string {
	var sources []string
	if raw, err := os.ReadFile(filepath.Join(sourceDir, "starter.json")); err == nil {
		var meta struct {
			Run string `json:"run"`
		}
		if json.Unmarshal(raw, &meta) == nil {
			sources = append(sources, meta.Run)
		}
	}
	if raw, err := os.ReadFile(filepath.Join(sourceDir, "README.md")); err == nil {
		sources = append(sources, string(raw))
	}
	for _, text := range sources {
		if m := copyEnv.FindStringSubmatch(text); m != nil {
			return m[1]
		}
	}
	return ""
}

var markdownLink = regexp.MustCompile(`\]\(([^)\s]+)\)`)

// rewriteReadme makes the README of a starter fit a project that
// `lumo init` created: the project is not inside the examples repository.
func rewriteReadme(readme, sourceName string, files map[string][]byte) string {
	// A link that leaves the folder points to the published page.
	base, _ := url.Parse(ExamplesSite + "/starters/" + sourceName + "/")
	readme = markdownLink.ReplaceAllStringFunc(readme, func(link string) string {
		target := markdownLink.FindStringSubmatch(link)[1]
		ref, err := url.Parse(target)
		if err != nil || ref.Scheme != "" || ref.Host != "" || strings.HasPrefix(target, "#") || strings.HasPrefix(target, "/") {
			return link
		}
		if _, own := files[strings.TrimPrefix(path.Clean(ref.Path), "./")]; own {
			return link
		}
		return "](" + base.ResolveReference(ref).String() + ")"
	})

	// The steps start inside the project folder.
	var out []string
	for _, line := range strings.Split(readme, "\n") {
		if strings.TrimSpace(line) == "cd starters/"+sourceName {
			continue
		}
		out = append(out, line)
	}
	readme = strings.Join(out, "\n")
	for _, r := range readmeSentences {
		readme = strings.ReplaceAll(readme, r[0], r[1])
	}
	// `lumo init` created the project already: the command that creates it
	// and installs its packages becomes the install alone.
	readme = createCommand.ReplaceAllString(readme, "npm install\n")
	readme = checkoutSentence.ReplaceAllString(readme, "Run the commands in the folder of the project.")
	return readme
}

var (
	// "npx create-lumo-agent my-agent" and the "cd my-agent" after it.
	createCommand = regexp.MustCompile(`(?m)^npx create-lumo-agent (\S+)\ncd (\S+)\n`)
	// The sentence that tells a reader of the examples repository which
	// lines to run in place of the two above.
	checkoutSentence = regexp.MustCompile("In a checkout of the examples repository, the first two lines are `cd starters/[a-z0-9-]+` and `npm install`\\.")
)

// readmeSentences are the sentences of the source READMEs that speak about
// the examples repository, and what a created project says in their place.
var readmeSentences = [][2]string{
	{"From the root of the examples repository:", "In the folder of the project:"},
	{"Copy this folder. It needs", "The project needs"},
	{"Copy this folder, then install its packages", "Install the packages"},
}

// Paths returns the sorted paths of a template.
func Paths(files map[string][]byte) []string {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	return paths
}

// Diff compares a template with the copy that is embedded in the CLI and
// returns one line for each difference.
func Diff(want, got map[string][]byte) []string {
	var diffs []string
	for _, p := range Paths(want) {
		have, ok := got[p]
		switch {
		case !ok:
			diffs = append(diffs, "missing in the copy: "+p)
		case !bytes.Equal(have, want[p]):
			diffs = append(diffs, "differs from the source: "+p)
		}
	}
	for _, p := range Paths(got) {
		if _, ok := want[p]; !ok {
			diffs = append(diffs, "not in the source any more: "+p)
		}
	}
	return diffs
}

// Write replaces the template folder with the files of a template.
func Write(templateDir string, files map[string][]byte) error {
	if err := os.RemoveAll(templateDir); err != nil {
		return err
	}
	for _, p := range Paths(files) {
		dest := filepath.Join(templateDir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dest, files[p], 0o644); err != nil {
			return err
		}
	}
	return nil
}
