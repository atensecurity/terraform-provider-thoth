package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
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

// GetOrgLimits reads the organisation's limits and the exceptions to them. A workspace that never set one answers
// configured = false and empty lists.
func (c *Client) GetOrgLimits(ctx context.Context) (map[string]any, error) {
	out := map[string]any{}
	err := c.doJSON(ctx, http.MethodGet, c.tenantPath("org-limits"), nil, nil, &out, true)
	return out, err
}

// PutOrgLimits saves every limit that should exist. It is not sent twice: the first may have been saved, and the second
// would then answer with a conflict.
func (c *Client) PutOrgLimits(ctx context.Context, payload map[string]any) (map[string]any, error) {
	out := map[string]any{}
	err := c.doJSON(ctx, http.MethodPut, c.tenantPath("org-limits"), nil, payload, &out, false)
	return out, err
}

// DeleteOrgLimits removes every limit and exception, if they are still at this revision.
func (c *Client) DeleteOrgLimits(ctx context.Context, revision int64) error {
	query := map[string]string{"expected_revision": strconv.FormatInt(revision, 10)}
	return c.doJSON(ctx, http.MethodDelete, c.tenantPath("org-limits"), query, nil, nil, false)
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
