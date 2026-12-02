// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"github.com/hashicorp/nomad/honeytoken"
)

// newHoneyGuard builds the honey NOMAD_TOKEN detector for the agent's HTTP
// servers. It returns nil (a pass-through) when honey tokens are disabled.
func newHoneyGuard(agent *Agent, config *Config) (*honeytoken.Guard, error) {
	if !config.Honeytoken.IsEnabled() {
		return nil, nil
	}
	ht := config.Honeytoken.Copy()
	if err := ht.Finalize(); err != nil {
		return nil, err
	}
	self := ""
	if len(config.normalizedAddrs.HTTP) > 0 {
		scheme := "http://"
		if config.TLSConfig != nil && config.TLSConfig.EnableHTTP {
			scheme = "https://"
		}
		self = scheme + config.normalizedAddrs.HTTP[0]
	}
	return honeytoken.NewGuard(ht, self, agent.httpLogger)
}
