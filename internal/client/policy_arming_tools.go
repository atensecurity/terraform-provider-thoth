package client

import (
	"context"
	"net/http"
	"strings"
)

// GetPolicyArmingTools reads which declared tools arm a policy rule that carries after_class (govapi
// thoth_policy_arming_tools.go). classes may be empty (every class a rule accepts, or the rule's own after_class when
// policyID is set); environment is required with policyID. It changes nothing.
func (c *Client) GetPolicyArmingTools(ctx context.Context, classes []string, policyID, environment string) (map[string]any, error) {
	query := map[string]string{}
	if len(classes) > 0 {
		query["class"] = strings.Join(classes, ",")
	}
	if policyID = strings.TrimSpace(policyID); policyID != "" {
		query["policy_id"] = policyID
		query["env"] = strings.TrimSpace(environment)
	}
	out := map[string]any{}
	err := c.doJSON(ctx, http.MethodGet, c.tenantPath("policies/arming-tools"), query, nil, &out, true)
	return out, err
}
