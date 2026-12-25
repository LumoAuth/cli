package config

import "os"

// Environment names of the CLI. The names that start with LUMOAUTH_ are the
// ones that the SDKs and the MCP packages read too (sdk-contract/README.md,
// "Environment variables"), so one .env file serves all of them. Help text
// and docs show only these.
//
// The names that start with LUMO_ are the only names that the CLI read up to
// and including version 2.0.0; the LUMOAUTH_ names are read by the releases
// after it. The old names keep working so that no script breaks: a canonical
// name wins, the old name is read second. A script that must run on 2.0.0
// and on a later release sets the LUMO_ name.
const (
	EnvAPIKey          = "LUMOAUTH_API_KEY"
	EnvOrgID           = "LUMOAUTH_ORG_ID"
	EnvURL             = "LUMOAUTH_URL"
	EnvProfile         = "LUMOAUTH_PROFILE"
	EnvOutputFormat    = "LUMOAUTH_OUTPUT_FORMAT"
	EnvInsecure        = "LUMOAUTH_INSECURE"
	EnvHome            = "LUMOAUTH_HOME"
	EnvSDKPath         = "LUMOAUTH_SDK_PATH"
	EnvMcpClientSecret = "LUMOAUTH_MCP_CLIENT_SECRET"
)

// legacyEnv lists, per canonical name, the older names in the order in which
// they are read.
var legacyEnv = map[string][]string{
	EnvAPIKey:          {"LUMO_API_KEY"},
	EnvOrgID:           {"LUMO_ORG", "LUMO_ORG_ID"},
	EnvURL:             {"LUMO_BASE_URL"},
	EnvProfile:         {"LUMO_PROFILE"},
	EnvOutputFormat:    {"LUMO_OUTPUT_FORMAT"},
	EnvInsecure:        {"LUMO_INSECURE"},
	EnvHome:            {"LUMO_CONFIG_DIR"},
	EnvSDKPath:         {"LUMO_SDK_PATH"},
	EnvMcpClientSecret: {"LUMO_MCP_CLIENT_SECRET"},
}

// Env returns the value of a setting from the environment: the canonical
// name first, then the older names. An empty value counts as not set.
func Env(canonical string) string {
	v, _ := EnvWithSource(canonical)
	return v
}

// EnvWithSource is Env plus the name that held the value ("" when none did),
// for messages that say where a value came from.
func EnvWithSource(canonical string) (value, name string) {
	if v := os.Getenv(canonical); v != "" {
		return v, canonical
	}
	for _, old := range legacyEnv[canonical] {
		if v := os.Getenv(old); v != "" {
			return v, old
		}
	}
	return "", ""
}

// LegacyEnvNames returns the older names of a canonical one (for tests and
// for the docs table).
func LegacyEnvNames(canonical string) []string {
	return append([]string(nil), legacyEnv[canonical]...)
}
