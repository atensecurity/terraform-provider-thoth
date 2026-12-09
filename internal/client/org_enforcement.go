package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// The organisation enforcement floor (govapi org_enforcement.go). One layer per workspace: the floor, and the
// exceptions that let a named agent run below it until they expire.
//
// A PUT replaces the whole layer, and a request authenticated by an API key can only tighten it: it may turn the
// floor on, keep it, remove an exception or shorten one. Lowering the floor, removing it, and adding or
// lengthening an exception need a signed-in org admin with a recent second factor. DELETE removes the layer, which
// lowers the floor when one is set, so a key is refused it.

// GetOrgEnforcement reads the layer. A workspace that never set one answers configured = false and floor_mode "".
func (c *Client) GetOrgEnforcement(ctx context.Context) (map[string]any, error) {
	out := map[string]any{}
	err := c.doJSON(ctx, http.MethodGet, c.tenantPath("org-enforcement"), nil, nil, &out, true)
	return out, err
}

// PutOrgEnforcement saves the whole layer: floor_mode and every exception that should exist.
func (c *Client) PutOrgEnforcement(ctx context.Context, payload map[string]any) (map[string]any, error) {
	out := map[string]any{}
	err := c.doJSON(ctx, http.MethodPut, c.tenantPath("org-enforcement"), nil, payload, &out, true)
	return out, err
}

// DeleteOrgEnforcement removes the layer: the floor and every exception.
func (c *Client) DeleteOrgEnforcement(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodDelete, c.tenantPath("org-enforcement"), nil, nil, nil, true)
}

// GetAgentEffectiveSettings reads the enforcement mode the layers resolve to for one registered agent, which layer
// decided it and whether the agent layer may change it. It answers 404 for an agent that is not registered.
func (c *Client) GetAgentEffectiveSettings(ctx context.Context, agentID string) (map[string]any, error) {
	normalized := strings.TrimSpace(agentID)
	if normalized == "" {
		return nil, errors.New("agent_id must be non-empty")
	}
	out := map[string]any{}
	path := c.tenantPath(fmt.Sprintf("agents/%s/effective-settings", url.PathEscape(normalized)))
	err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &out, true)
	return out, err
}
