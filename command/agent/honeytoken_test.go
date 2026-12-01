// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hashicorp/nomad/ci"
	"github.com/shoenig/test/must"
)

func TestConfig_ParseHoneytoken(t *testing.T) {
	ci.Parallel(t)
	path := filepath.Join(t.TempDir(), "agent.hcl")
	must.NoError(t, os.WriteFile(path, []byte(`
honeytoken {
  enabled           = true
  cluster_key       = "0123456789abcdef0123456789abcdef"
  vault_addr        = "http://127.0.0.1:8200"
  default_action    = "stop-job"
  slack_webhook_url = "https://hooks.slack.invalid/x"
  xmatters_url      = "https://example.xmatters.invalid/api/integration/1/functions/x/triggers"
  webhook_url       = "https://hooks.invalid/honey"
  webhook_secret    = "s3cret"
}
`), 0o600))
	c, err := ParseConfigFile(path)
	must.NoError(t, err)
	must.NotNil(t, c.Honeytoken)
	must.True(t, c.Honeytoken.IsEnabled())
	must.Eq(t, "stop-job", c.Honeytoken.DefaultAction)
	must.SliceEmpty(t, c.ExtraKeysHCL)

	merged := DefaultConfig().Merge(c)
	must.True(t, merged.Honeytoken.IsEnabled())
	must.NoError(t, merged.Honeytoken.Finalize())
	must.Eq(t, "nomad-prd-token", merged.Honeytoken.VaultMount)
	must.Eq(t, "VAULT_TOKEN", merged.Honeytoken.VaultEnv)
	must.Eq(t, "NOMAD_TOKEN", merged.Honeytoken.NomadEnv)

	cc, err := convertClientConfig(merged)
	must.NoError(t, err)
	must.True(t, cc.Honeytoken.IsEnabled())
}
