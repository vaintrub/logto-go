// Package client provides a self-contained client for Logto Identity Provider.
package client

import (
	"context"
	"strings"
	"time"

	"github.com/vaintrub/logto-go/models"
)

// Client defines the interface for interacting with Logto Identity Provider.
type Client interface {
	// Health
	Ping(ctx context.Context) error

	// M2M Auth
	// AuthenticateM2M obtains an M2M access token for the Management API.
	// The token is cached internally and refreshed automatically when expired.
	AuthenticateM2M(ctx context.Context) (*TokenResult, error)
	// GetOrganizationToken obtains an M2M token scoped to a specific organization.
	// IMPORTANT: This method does NOT cache tokens. Caching is the caller's responsibility.
	// Use TokenResult.ExpiresAt for cache TTL calculations.
	GetOrganizationToken(ctx context.Context, orgID string) (*TokenResult, error)
	// GetResourceToken obtains an M2M token for a specific API resource.
	// Use this to get tokens for external APIs registered in Logto.
	// IMPORTANT: This method does NOT cache tokens. Caching is the caller's responsibility.
	// Use TokenResult.ExpiresAt for cache TTL calculations.
	GetResourceToken(ctx context.Context, resource string, scopes ...string) (*TokenResult, error)

	// Users (GET /users, GET /users/{userId}, POST /users, PATCH /users/{userId}, DELETE /users/{userId})
	GetUser(ctx context.Context, userID string) (*models.User, error)
	GetUserByEmail(ctx context.Context, email string) (*models.User, error)
	ListUsers(config IteratorConfig) *Iterator[models.User]
	CreateUser(ctx context.Context, user models.UserCreate) (*models.User, error)
	UpdateUser(ctx context.Context, userID string, update models.UserUpdate) (*models.User, error)
	DeleteUser(ctx context.Context, userID string) error
	SuspendUser(ctx context.Context, userID string, suspended bool) error
	GetUserRoles(ctx context.Context, userID string) ([]models.Role, error)
	ReplaceUserRoles(ctx context.Context, userID string, roleIDs []string) error
	PatchCustomData(ctx context.Context, userID string, customData map[string]interface{}) (map[string]interface{}, error)

	// User Password (GET/PATCH/POST /users/{userId}/password)
	UpdateUserPassword(ctx context.Context, userID string, update models.UserPasswordUpdate) error
	VerifyUserPassword(ctx context.Context, userID, password string) (bool, error)
	HasUserPassword(ctx context.Context, userID string) (bool, error)

	// Organizations (GET /organizations, GET /organizations/{id}, POST/PATCH/DELETE)
	GetOrganization(ctx context.Context, orgID string) (*models.Organization, error)
	ListOrganizations(config ListOrganizationsRequest) *Iterator[models.Organization]
	ListUserOrganizations(ctx context.Context, userID string) ([]models.UserOrganization, error)
	CreateOrganization(ctx context.Context, org models.OrganizationCreate) (*models.Organization, error)
	UpdateOrganization(ctx context.Context, orgID string, update models.OrganizationUpdate) (*models.Organization, error)
	DeleteOrganization(ctx context.Context, orgID string) error

	// Organization Members (GET/POST/DELETE /organizations/{id}/users/*)
	ListOrganizationMembers(orgID string, config IteratorConfig) *Iterator[models.OrganizationMember]
	ListOrganizationMembersWithFilter(orgID string, request ListOrganizationMembersRequest) *Iterator[models.OrganizationMember]
	AddUserToOrganization(ctx context.Context, orgID, userID string, roleIDs []string) error
	AddUsersToOrganization(ctx context.Context, orgID string, userIDs []string) error // Batch add
	RemoveUserFromOrganization(ctx context.Context, orgID, userID string) error
	UpdateUserRoles(ctx context.Context, orgID, userID string, update models.UserOrganizationRolesUpdate) error
	AssignRolesToOrganizationUsers(ctx context.Context, orgID string, userIDs, roleIDs []string) error // Batch assign roles
	GetUserRolesInOrganization(ctx context.Context, orgID, userID string) ([]models.OrganizationRole, error)
	GetUserScopesInOrganization(ctx context.Context, orgID, userID string) ([]models.OrganizationScope, error)

	// Organization Applications (GET/POST/DELETE /organizations/{id}/applications/*)
	ListOrganizationApplications(orgID string, config IteratorConfig) *Iterator[models.Application]
	AddOrganizationApplications(ctx context.Context, orgID string, applicationIDs []string) error
	RemoveApplicationFromOrganization(ctx context.Context, orgID, applicationID string) error
	GetOrganizationApplicationRoles(ctx context.Context, orgID, applicationID string) ([]models.OrganizationRole, error)
	AssignOrganizationApplicationRoles(ctx context.Context, orgID, applicationID string, roleIDs []string) error
	RemoveRolesFromOrganizationApplication(ctx context.Context, orgID, applicationID string, roleIDs []string) error

	// Organization Roles (GET/POST/PATCH/DELETE /organization-roles)
	GetOrganizationRole(ctx context.Context, roleID string) (*models.OrganizationRole, error)
	ListOrganizationRoles(config IteratorConfig) *Iterator[models.OrganizationRole]
	CreateOrganizationRole(ctx context.Context, role models.OrganizationRoleCreate) (*models.OrganizationRole, error)
	UpdateOrganizationRole(ctx context.Context, roleID string, update models.OrganizationRoleUpdate) (*models.OrganizationRole, error)
	DeleteOrganizationRole(ctx context.Context, roleID string) error

	// Organization Role Scopes (GET/PUT/POST/DELETE /organization-roles/{id}/scopes)
	GetOrganizationRoleScopes(ctx context.Context, roleID string) ([]models.OrganizationScope, error)
	SetOrganizationRoleScopes(ctx context.Context, roleID string, scopeIDs []string) error
	AddOrganizationRoleScopes(ctx context.Context, roleID string, scopeIDs []string) error
	RemoveScopeFromOrganizationRole(ctx context.Context, roleID, scopeID string) error

	// Organization Role Resource Scopes (GET/POST /organization-roles/{id}/resource-scopes)
	GetOrganizationRoleResourceScopes(ctx context.Context, roleID string) ([]models.APIResourceScope, error)
	AssignResourceScopesToOrganizationRole(ctx context.Context, roleID string, scopeIDs []string) error

	// Organization Scopes (GET/POST/PATCH/DELETE /organization-scopes)
	GetOrganizationScope(ctx context.Context, scopeID string) (*models.OrganizationScope, error)
	ListOrganizationScopes(config IteratorConfig) *Iterator[models.OrganizationScope]
	CreateOrganizationScope(ctx context.Context, scope models.OrganizationScopeCreate) (*models.OrganizationScope, error)
	UpdateOrganizationScope(ctx context.Context, scopeID string, update models.OrganizationScopeUpdate) (*models.OrganizationScope, error)
	DeleteOrganizationScope(ctx context.Context, scopeID string) error

	// API Resources (GET/POST/PATCH/DELETE /resources)
	GetAPIResource(ctx context.Context, resourceID string) (*models.APIResource, error)
	ListAPIResources(config IteratorConfig) *Iterator[models.APIResource]
	CreateAPIResource(ctx context.Context, resource models.APIResourceCreate) (*models.APIResource, error)
	UpdateAPIResource(ctx context.Context, resourceID string, update models.APIResourceUpdate) (*models.APIResource, error)
	DeleteAPIResource(ctx context.Context, resourceID string) error

	// API Resource Scopes (GET/POST/PATCH/DELETE /resources/{id}/scopes)
	GetAPIResourceScope(ctx context.Context, resourceID, scopeID string) (*models.APIResourceScope, error)
	ListAPIResourceScopes(resourceID string, config IteratorConfig) *Iterator[models.APIResourceScope]
	CreateAPIResourceScope(ctx context.Context, resourceID string, scope models.APIResourceScopeCreate) (*models.APIResourceScope, error)
	UpdateAPIResourceScope(ctx context.Context, resourceID, scopeID string, update models.APIResourceScopeUpdate) (*models.APIResourceScope, error)
	DeleteAPIResourceScope(ctx context.Context, resourceID, scopeID string) error

	// Applications (GET/POST /applications)
	ListApplications(config IteratorConfig) *Iterator[models.Application]
	CreateApplication(ctx context.Context, app models.ApplicationCreate) (*models.Application, error)

	// Roles - Global/Tenant-level roles (GET/POST/PATCH/DELETE /roles)
	GetRole(ctx context.Context, roleID string) (*models.Role, error)
	ListRoles(config IteratorConfig) *Iterator[models.Role]
	CreateRole(ctx context.Context, role models.RoleCreate) (*models.Role, error)
	UpdateRole(ctx context.Context, roleID string, update models.RoleUpdate) (*models.Role, error)
	DeleteRole(ctx context.Context, roleID string) error

	// Role Scopes - API resource scopes assigned to roles (GET/POST/DELETE /roles/{id}/scopes)
	ListRoleScopes(roleID string, config IteratorConfig) *Iterator[models.APIResourceScope]
	AssignRoleScopes(ctx context.Context, roleID string, scopeIDs []string) error
	RemoveScopeFromRole(ctx context.Context, roleID, scopeID string) error

	// Role Users - Users assigned to roles (GET/POST/DELETE /roles/{id}/users)
	ListRoleUsers(roleID string, config IteratorConfig) *Iterator[models.User]
	AssignRoleToUsers(ctx context.Context, roleID string, userIDs []string) error
	RemoveRoleFromUser(ctx context.Context, roleID, userID string) error

	// Role Applications - M2M applications assigned to roles (GET/POST/DELETE /roles/{id}/applications)
	ListRoleApplications(roleID string, config IteratorConfig) *Iterator[models.Application]
	AssignRoleToApplications(ctx context.Context, roleID string, applicationIDs []string) error
	RemoveRoleFromApplication(ctx context.Context, roleID, applicationID string) error

	// Invitations (GET/POST/DELETE /organization-invitations)
	CreateOrganizationInvitation(ctx context.Context, invitation models.OrganizationInvitationCreate) (*models.OrganizationInvitation, error)
	ListOrganizationInvitations(ctx context.Context, orgID string) ([]models.OrganizationInvitation, error)
	GetOrganizationInvitation(ctx context.Context, invitationID string) (*models.OrganizationInvitation, error)
	DeleteOrganizationInvitation(ctx context.Context, invitationID string) error
	SendInvitationMessage(ctx context.Context, invitationID, magicLink string) error
	UpdateOrganizationInvitationStatus(ctx context.Context, invitationID string, status models.InvitationStatus, acceptedUserID *string) error
	// Verification Codes (POST /api/verification-codes)
	RequestVerificationCode(ctx context.Context, req VerificationCodeRequest) error
	VerifyCode(ctx context.Context, req VerifyCodeRequest) error

	// One-Time Tokens (POST /api/one-time-tokens)
	CreateOneTimeToken(ctx context.Context, token models.OneTimeTokenCreate) (*models.OneTimeTokenResult, error)

	// Subject Tokens / User Impersonation (POST /api/subject-tokens, POST /oidc/token)
	// CreateSubjectToken creates a subject token for user impersonation.
	CreateSubjectToken(ctx context.Context, userID string, tokenCtx SubjectTokenContext) (*SubjectTokenResult, error)
	// ExchangeSubjectToken exchanges a subject token for an access token (RFC 8693).
	ExchangeSubjectToken(ctx context.Context, subjectToken string, opts ...TokenExchangeOption) (*TokenResult, error)
	// GetUserAccessToken is a convenience method combining CreateSubjectToken and ExchangeSubjectToken.
	GetUserAccessToken(ctx context.Context, userID string, opts ...TokenExchangeOption) (*TokenResult, error)

	// JWT Customizer (PUT/GET/DELETE /api/configs/jwt-customizer/{tokenType})
	// UpsertJWTCustomizer creates or updates a JWT customizer for the given token type.
	// tokenType: "access-token" or "client-credentials"
	UpsertJWTCustomizer(ctx context.Context, tokenType string, config JWTCustomizerConfig) error
	// GetJWTCustomizer retrieves the JWT customizer configuration. Returns nil if not configured.
	GetJWTCustomizer(ctx context.Context, tokenType string) (*JWTCustomizerConfig, error)
	// DeleteJWTCustomizer removes the JWT customizer for the given token type.
	DeleteJWTCustomizer(ctx context.Context, tokenType string) error
}

// m2mTokenCache holds cached M2M access tokens (internal use only)
type m2mTokenCache struct {
	accessToken string
	expiresAt   time.Time
}

// TokenResult represents an OAuth 2.0 token response.
// Used for both regular M2M tokens and organization-scoped tokens.
//
// For GetOrganizationToken: caching is the caller's responsibility.
// Use ExpiresAt for cache TTL calculation.
type TokenResult struct {
	// AccessToken is the JWT token to use in Authorization header
	AccessToken string `json:"access_token"`
	// TokenType is typically "Bearer"
	TokenType string `json:"token_type"`
	// ExpiresIn is the token lifetime in seconds (from Logto response)
	ExpiresIn int `json:"expires_in"`
	// ExpiresAt is the computed expiration time (time.Now() + ExpiresIn)
	// Use this for cache TTL calculations
	ExpiresAt time.Time `json:"-"`
	// Scope contains the granted scopes as space-separated string (per RFC 6749)
	Scope string `json:"scope"`
}

// GetScopes returns the scopes as a string slice.
// Splits the space-separated scope string per OAuth 2.0 RFC 6749.
func (t *TokenResult) GetScopes() []string {
	if t.Scope == "" {
		return []string{}
	}
	return strings.Fields(t.Scope)
}

// HasScope checks if the token has the specified scope.
func (t *TokenResult) HasScope(scope string) bool {
	for _, s := range t.GetScopes() {
		if s == scope {
			return true
		}
	}
	return false
}
