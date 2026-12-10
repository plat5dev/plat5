package main

import "github.com/gofiber/fiber/v3"

type routeManifest struct {
	Service string          `json:"service"`
	Routes  []manifestRoute `json:"routes"`
}

type manifestRoute struct {
	Path      string   `json:"path"`
	Methods   []string `json:"methods"`
	NodeParam string   `json:"node_param,omitempty"`
	UserParam string   `json:"user_param,omitempty"`
}

var auditRoutesManifest = routeManifest{
	Service: "audit",
	Routes: []manifestRoute{
		{Path: "/nodes/{node_id}/audit-events", Methods: []string{"GET"}, NodeParam: "node_id"},
		{Path: "/users/{user_id}/audit-events", Methods: []string{"GET"}, UserParam: "user_id"},
		{Path: "/resources/{type}/{id}/audit-events", Methods: []string{"GET"}},
	},
}

func routesManifestHandler(c fiber.Ctx) error {
	return c.JSON(auditRoutesManifest)
}
