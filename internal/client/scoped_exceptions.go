package client

import (
	"context"
	"net/http"
	"strings"
)

// GetScopedExceptions reads what approvals let agents do again without asking, soonest to end first (govapi
// allow_again.go). agentID may be empty: every agent. It changes nothing.
func (c *Client) GetScopedExceptions(ctx context.Context, agentID string) (map[string]any, error) {
	query := map[string]string{}
	if agentID = strings.TrimSpace(agentID); agentID != "" {
		query["agent_id"] = agentID
	}
	out := map[string]any{}
	err := c.doJSON(ctx, http.MethodGet, c.tenantPath("v1/scoped-exceptions"), query, nil, &out, true)
	return out, err
}
