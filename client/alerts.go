// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package client

// NodeAuthToken returns the token this client authenticates to the servers
// with. The agent uses it to report honey token events as this node.
func (c *Client) NodeAuthToken() string {
	return c.nodeAuthToken()
}
