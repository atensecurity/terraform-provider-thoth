package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A change made with an API key to an active rule waits as a pending
// replacement beside it, and the active rule keeps enforcing its current
// content (GovAPI, owner decision of 11 December 2026). The provider reads the
// rule as written, pending, so an update is not reported as an inconsistent
// result and a later plan shows no drift.
func TestGetPolicyReadsAPendingReplacementUnderTheActiveRulesID(t *testing.T) {
	t.Parallel()
	body := `{"policies":[
		{"id":"live1","name":"Block exports","enforcement":"review","status":"active"},
		{"id":"staged1","name":"Block exports","enforcement":"block","status":"pending","replaces_policy_id":"live1"},
		{"id":"old1","name":"Block exports","enforcement":"monitor","status":"rejected","replaces_policy_id":"live1"},
		{"id":"other","name":"Other","enforcement":"block","status":"active"}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c, err := New(Config{BaseURL: srv.URL, TenantID: "example-tenant", AuthToken: "token"})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	row, err := c.GetPolicy(context.Background(), "live1", "prod")
	if err != nil {
		t.Fatalf("GetPolicy() error = %v", err)
	}
	if row["id"] != "live1" || row["enforcement"] != "block" || row["status"] != "pending" || row["live_status"] != "active" {
		t.Fatalf("GetPolicy() = %v, want the pending content under live1, status pending, live_status active", row)
	}
	if _, ok := row["replaces_policy_id"]; ok {
		t.Fatalf("GetPolicy() kept replaces_policy_id: %v", row)
	}
	row, err = c.GetPolicy(context.Background(), "other", "prod")
	if err != nil || row["status"] != "active" || row["enforcement"] != "block" {
		t.Fatalf("a rule with no pending replacement reads as itself: %v, %v", row, err)
	}
}
