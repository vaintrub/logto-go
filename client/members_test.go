package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestListOrganizationMembersWithFilter_Query(t *testing.T) {
	tests := []struct {
		name    string
		request ListOrganizationMembersRequest
		want    url.Values
	}{
		{
			name:    "no filters",
			request: ListOrganizationMembersRequest{IteratorConfig: IteratorConfig{PageSize: 50}},
			want:    url.Values{"page": {"1"}, "page_size": {"50"}},
		},
		{
			name: "all filters",
			request: ListOrganizationMembersRequest{
				IteratorConfig:     IteratorConfig{PageSize: 10},
				Q:                  "alice",
				OrganizationRoleID: "org-role-1",
				RoleID:             "role-1",
			},
			want: url.Values{
				"page":               {"1"},
				"page_size":          {"10"},
				"q":                  {"alice"},
				"organizationRoleId": {"org-role-1"},
				"roleId":             {"role-1"},
			},
		},
		{
			name: "organization role only",
			request: ListOrganizationMembersRequest{
				IteratorConfig:     IteratorConfig{PageSize: 20},
				OrganizationRoleID: "org-role-1",
			},
			want: url.Values{"page": {"1"}, "page_size": {"20"}, "organizationRoleId": {"org-role-1"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got url.Values
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if mockM2MTokenResponse(w, r) {
					return
				}
				if r.URL.Path == "/api/organizations/org-1/users" {
					got = r.URL.Query()
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Total-Number", "1")
					_, _ = w.Write([]byte(`[{"id":"user-1","name":"Alice","organizationRoles":[{"id":"org-role-1","name":"Customer"}]}]`))
					return
				}
				http.NotFound(w, r)
			}))
			defer server.Close()

			adapter := newTestAdapter(t, server.URL)
			members, err := adapter.ListOrganizationMembersWithFilter("org-1", tt.request).Collect(context.Background())
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(members) != 1 || members[0].User.ID != "user-1" {
				t.Fatalf("unexpected members: %+v", members)
			}
			if len(members[0].Roles) != 1 || members[0].Roles[0].ID != "org-role-1" {
				t.Errorf("unexpected roles: %+v", members[0].Roles)
			}
			if got.Encode() != tt.want.Encode() {
				t.Errorf("query = %q, want %q", got.Encode(), tt.want.Encode())
			}
		})
	}
}

func TestListOrganizationMembersWithFilter_EmptyOrgID(t *testing.T) {
	adapter := newTestAdapter(t, "http://127.0.0.1:0")
	_, err := adapter.ListOrganizationMembersWithFilter("", ListOrganizationMembersRequest{}).Collect(context.Background())
	if err == nil {
		t.Fatal("expected validation error, got nil")
	}
	var vErr *ValidationError
	if !errors.As(err, &vErr) || vErr.Field != "orgID" {
		t.Errorf("expected orgID validation error, got %v", err)
	}
}
