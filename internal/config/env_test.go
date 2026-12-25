package config

import "testing"

func TestEnvReadsTheStandardNameFirstAndTheOldNameSecond(t *testing.T) {
	t.Setenv("LUMOAUTH_API_KEY", "")
	t.Setenv("LUMO_API_KEY", "old")
	if v, name := EnvWithSource(EnvAPIKey); v != "old" || name != "LUMO_API_KEY" {
		t.Fatalf("the old name must still work: %q from %q", v, name)
	}
	t.Setenv("LUMOAUTH_API_KEY", "new")
	if v, name := EnvWithSource(EnvAPIKey); v != "new" || name != "LUMOAUTH_API_KEY" {
		t.Fatalf("the standard name comes first: %q from %q", v, name)
	}
}

func TestEveryOldNameIsStillRead(t *testing.T) {
	cases := map[string][]string{
		EnvAPIKey: {"LUMO_API_KEY"}, EnvOrgID: {"LUMO_ORG", "LUMO_ORG_ID"}, EnvURL: {"LUMO_BASE_URL"},
		EnvProfile: {"LUMO_PROFILE"}, EnvOutputFormat: {"LUMO_OUTPUT_FORMAT"}, EnvInsecure: {"LUMO_INSECURE"},
		EnvHome: {"LUMO_CONFIG_DIR"}, EnvSDKPath: {"LUMO_SDK_PATH"}, EnvMcpClientSecret: {"LUMO_MCP_CLIENT_SECRET"},
	}
	for canonical, olds := range cases {
		for _, old := range olds {
			t.Setenv(canonical, "")
			for _, other := range LegacyEnvNames(canonical) {
				t.Setenv(other, "")
			}
			t.Setenv(old, "value-of-"+old)
			if got := Env(canonical); got != "value-of-"+old {
				t.Errorf("%s must be read for %s, got %q", old, canonical, got)
			}
		}
	}
}

func TestConfigDirFollowsLumoauthHome(t *testing.T) {
	t.Setenv("LUMO_CONFIG_DIR", "/old/dir")
	t.Setenv("LUMOAUTH_HOME", "/new/home")
	if got := ConfigDir(); got != "/new/home" {
		t.Fatalf("ConfigDir = %q", got)
	}
	t.Setenv("LUMOAUTH_HOME", "")
	if got := ConfigDir(); got != "/old/dir" {
		t.Fatalf("the old directory name must still work, got %q", got)
	}
}
