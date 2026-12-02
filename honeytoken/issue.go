// Copyright IBM Corp. 2015, 2026
// SPDX-License-Identifier: BUSL-1.1

package honeytoken

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

var issueClient = &http.Client{Timeout: 15 * time.Second}

// IssueVaultToken asks the nomad-prd-token Vault plugin for a honey Vault
// token. The request carries only the workload identity JWT: issue is an
// unauthenticated path on the plugin, which verifies the JWT against
// Nomad's JWKS.
func IssueVaultToken(ctx context.Context, vaultAddr, mount, jwt string) (string, error) {
	if vaultAddr == "" {
		return "", fmt.Errorf("no vault_addr configured")
	}
	if jwt == "" {
		return "", fmt.Errorf("task has no workload identity")
	}
	body, _ := json.Marshal(map[string]string{"jwt": jwt})
	u := strings.TrimRight(vaultAddr, "/") + "/v1/" + strings.Trim(mount, "/") + "/issue"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := issueClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("issue: status %d: %s", resp.StatusCode, bytes.TrimSpace(msg))
	}
	var out struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", fmt.Errorf("issue: decoding response: %w", err)
	}
	if out.Data.Token == "" {
		return "", fmt.Errorf("issue: empty token in response")
	}
	return out.Data.Token, nil
}

// OptedOut reports whether any of the meta maps (job, group, task) sets
// honeytoken = "off". The most specific map wins.
func OptedOut(metas ...map[string]string) bool {
	off := false
	for _, m := range metas {
		if v, ok := m[MetaOptOut]; ok {
			off = strings.EqualFold(v, "off") || strings.EqualFold(v, "false")
		}
	}
	return off
}
