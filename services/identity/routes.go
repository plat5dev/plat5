package main

import "github.com/gofiber/fiber/v3"

// RouteManifestEntry describes one public service route on PORT for operator
// self-discovery via GET /internal/routes (Contract 6).
type RouteManifestEntry struct {
	Path      string   `json:"path"`
	Methods   []string `json:"methods"`
	NodeParam string   `json:"node_param,omitempty"`
	UserParam string   `json:"user_param,omitempty"`
}

// RouteManifest is returned by GET /internal/routes on INTERNAL_PORT.
type RouteManifest struct {
	Service string               `json:"service"`
	Routes  []RouteManifestEntry `json:"routes"`
}

var identityRouteManifest = RouteManifest{
	Service: "identity",
	Routes: []RouteManifestEntry{
		{Path: "/nodes", Methods: []string{"GET"}},
		{Path: "/nodes/{node_id}", Methods: []string{"GET", "PATCH", "DELETE"}, NodeParam: "node_id"},
		{Path: "/nodes/{node_id}/restore", Methods: []string{"POST"}, NodeParam: "node_id"},
		{Path: "/nodes/{node_id}/release-slug", Methods: []string{"POST"}, NodeParam: "node_id"},
		{Path: "/nodes/{root_id}/rate-limit-tier", Methods: []string{"GET", "PATCH"}, NodeParam: "root_id"},
		{Path: "/nodes/{node_id}/children/{kind}", Methods: []string{"GET", "POST"}, NodeParam: "node_id"},
		{Path: "/roots/{kind}", Methods: []string{"POST"}},
		{Path: "/nodes/{node_id}/roles", Methods: []string{"GET", "POST"}, NodeParam: "node_id"},
		{Path: "/nodes/{root_id}/roles/{role_id}", Methods: []string{"GET", "PATCH", "DELETE"}, NodeParam: "root_id"},
		{Path: "/nodes/{root_id}/permissions", Methods: []string{"GET"}, NodeParam: "root_id"},
		{Path: "/nodes/{root_id}/security-policy", Methods: []string{"GET", "PATCH"}, NodeParam: "root_id"},
		{Path: "/nodes/{node_id}/bindings", Methods: []string{"GET", "POST"}, NodeParam: "node_id"},
		{Path: "/nodes/{node_id}/bindings/{binding_id}", Methods: []string{"PATCH", "DELETE"}, NodeParam: "node_id"},
		{Path: "/nodes/{node_id}/memberships/{member_id}", Methods: []string{"GET"}, NodeParam: "node_id"},
		{Path: "/nodes/{root_id}/members", Methods: []string{"GET", "POST"}, NodeParam: "root_id"},
		{Path: "/nodes/{root_id}/members/lookup", Methods: []string{"POST"}, NodeParam: "root_id"},
		{Path: "/nodes/{root_id}/members/{member_id}", Methods: []string{"GET", "DELETE"}, NodeParam: "root_id"},
		{Path: "/nodes/{root_id}/members/{member_id}/status", Methods: []string{"PATCH"}, NodeParam: "root_id"},
		{Path: "/nodes/{root_id}/members/{member_id}/keys", Methods: []string{"GET", "POST"}, NodeParam: "root_id"},
		{Path: "/nodes/{root_id}/members/{member_id}/keys/{key_id}", Methods: []string{"PATCH", "DELETE"}, NodeParam: "root_id"},
		{Path: "/nodes/{root_id}/groups", Methods: []string{"GET", "POST"}, NodeParam: "root_id"},
		{Path: "/nodes/{root_id}/groups/{group_id}", Methods: []string{"GET", "PATCH", "DELETE"}, NodeParam: "root_id"},
		{Path: "/nodes/{root_id}/groups/{group_id}/members", Methods: []string{"GET", "POST"}, NodeParam: "root_id"},
		{Path: "/nodes/{root_id}/groups/{group_id}/members/{member_id}", Methods: []string{"DELETE"}, NodeParam: "root_id"},
		{Path: "/nodes/{node_id}/service-accounts", Methods: []string{"GET", "POST"}, NodeParam: "node_id"},
		{Path: "/nodes/{node_id}/service-accounts/{service_account_id}", Methods: []string{"GET", "PATCH", "DELETE"}, NodeParam: "node_id"},
		{Path: "/nodes/{node_id}/service-accounts/{service_account_id}/keys", Methods: []string{"GET", "POST"}, NodeParam: "node_id"},
		{Path: "/nodes/{node_id}/service-accounts/{service_account_id}/keys/{key_id}", Methods: []string{"PATCH", "DELETE"}, NodeParam: "node_id"},
		{Path: "/nodes/{root_id}/invites", Methods: []string{"GET", "POST"}, NodeParam: "root_id"},
		{Path: "/nodes/{root_id}/invites/{invite_id}", Methods: []string{"DELETE"}, NodeParam: "root_id"},
		{Path: "/users", Methods: []string{"GET"}},
		{Path: "/users/{user_id}", Methods: []string{"GET", "PATCH", "DELETE"}, UserParam: "user_id"},
		{Path: "/users/{user_id}/status", Methods: []string{"PATCH"}, UserParam: "user_id"},
		{Path: "/users/{user_id}/rate-limit-tier", Methods: []string{"GET", "PATCH"}, UserParam: "user_id"},
		{Path: "/users/{user_id}/idp-links", Methods: []string{"GET", "POST"}, UserParam: "user_id"},
		{Path: "/users/{user_id}/idp-links/{link_id}", Methods: []string{"DELETE"}, UserParam: "user_id"},
		{Path: "/users/{user_id}/nodes", Methods: []string{"GET"}, UserParam: "user_id"},
		{Path: "/users/{user_id}/memberships", Methods: []string{"GET"}, UserParam: "user_id"},
		{Path: "/users/{user_id}/keys", Methods: []string{"GET", "POST"}, UserParam: "user_id"},
		{Path: "/users/{user_id}/keys/{key_id}", Methods: []string{"PATCH", "DELETE"}, UserParam: "user_id"},
		{Path: "/users/{user_id}/invites/redeem", Methods: []string{"POST"}, UserParam: "user_id"},
		{Path: "/members/{member_id}/user", Methods: []string{"GET"}},
	},
}

func serveRouteManifest(c fiber.Ctx) error {
	return c.JSON(identityRouteManifest)
}
