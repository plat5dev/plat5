// Package config is the single source of truth for Plat5 deployment configs
// (`plat5.yml` + `services/*.yml`), multi-issuer trust configs (`IDP_CONFIG_FILE`,
// `AUTH_CONFIG_FILE`), JSON Schema & semantic validation, built-in identity/audit
// route expansion, served feed projections, and deployment plans.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

const (
	DefaultDeletionGrace       = "30d"
	DefaultPermissionSeparator = ":"
	DefaultRolesProperty       = "roles"
	RouteChecksPath            = "/access/routes"
	DefaultConnectTimeout      = "10s"
	DefaultReadTimeout         = "30s"
	DefaultMaxBodyBytes        = uint64(10_485_760)
	DefaultBuiltinMaxBodyBytes = uint64(65_536) // 64 KiB, aligned with X-Plat5-Signature Content-Digest body buffer

	DefaultIdentityURL = "http://identity:3000"
	DefaultAuditURL    = "http://audit:3002"

	UserScope   = "user"
	PublicScope = "public"
	AnyMember   = "any_member"

	IdentityService = "identity"
	AuditService    = "audit"

	AuthzModeNone              = "none"
	AuthzModeRBAC              = "rbac"
	AuthzModeExternalWithRoles = "external_with_roles"
	AuthzModeExternal          = "external"
)

// Verbs are the supported HTTP methods in canonical display/sort order.
var Verbs = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}

// VerbOrder returns the canonical sort rank of an HTTP method.
func VerbOrder(method string) int {
	for i, v := range Verbs {
		if v == method {
			return i
		}
	}
	return len(Verbs)
}

// AuditedByDefault reports whether an HTTP method is audited unless overridden.
func AuditedByDefault(method string) bool {
	switch method {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	default:
		return false
	}
}

// FieldError is one validation problem at a dotted field path, such as
// `services.api.scopes.project.routes[2].path`.
type FieldError struct {
	Path    string `json:"path"`
	Message string `json:"message"`
}

func (e FieldError) Error() string {
	if e.Path == "" {
		return e.Message
	}
	return e.Path + ": " + e.Message
}

// Tenancy holds optional multi-tenant tree configuration (`tenancy:` in plat5.yml).
type Tenancy struct {
	DeletionGrace string          `json:"deletion_grace,omitempty"`
	ReservedSlugs []string        `json:"reserved_slugs,omitempty"`
	PolicyClaims  []string        `json:"policy_claims,omitempty"`
	Kinds         map[string]Kind `json:"kinds"`
	Roles         map[string]Role `json:"roles,omitempty"`
	CreatorRole   string          `json:"creator_role,omitempty"`
	CustomRoles   CustomRoles     `json:"custom_roles,omitempty"`
}

// Config is the deployment configuration accepted by control-plane
// (`POST /apply`) and produced by loading `plat5.yml` + `services/*.yml`.
type Config struct {
	PermissionSeparator string             `json:"permission_separator,omitempty"`
	Defaults            Defaults           `json:"defaults,omitempty"`
	Tenancy             *Tenancy           `json:"tenancy,omitempty"`
	Authorizer          *Authorizer        `json:"authorizer,omitempty"`
	RateLimits          map[string]Policy  `json:"rate_limits,omitempty"`
	Identity            *BuiltinService    `json:"identity,omitempty"`
	Audit               *BuiltinService    `json:"audit,omitempty"`
	Services            map[string]Service `json:"services,omitempty"`
}

// HasTenancy reports whether multi-tenant trees (`tenancy.kinds`) are configured.
func (c *Config) HasTenancy() bool {
	return c != nil && c.Tenancy != nil && len(c.Tenancy.Kinds) > 0
}

// Kinds returns the configured tenancy kinds map, or nil when tenancy is omitted.
func (c *Config) Kinds() map[string]Kind {
	if c == nil || c.Tenancy == nil {
		return nil
	}
	return c.Tenancy.Kinds
}

// Roles returns the configured tenancy roles map, or nil when omitted.
func (c *Config) Roles() map[string]Role {
	if c == nil || c.Tenancy == nil {
		return nil
	}
	return c.Tenancy.Roles
}

// CreatorRole returns the top-level tenancy creator_role, or "".
func (c *Config) CreatorRole() string {
	if c == nil || c.Tenancy == nil {
		return ""
	}
	return c.Tenancy.CreatorRole
}

// CustomRoles returns the tenancy custom_roles config.
func (c *Config) CustomRoles() CustomRoles {
	if c == nil || c.Tenancy == nil {
		return CustomRoles{}
	}
	return c.Tenancy.CustomRoles
}

// ReservedSlugs returns the tenancy reserved_slugs slice, or nil.
func (c *Config) ReservedSlugs() []string {
	if c == nil || c.Tenancy == nil {
		return nil
	}
	return c.Tenancy.ReservedSlugs
}

// PolicyClaims returns the tenancy policy_claims slice, or nil.
func (c *Config) PolicyClaims() []string {
	if c == nil || c.Tenancy == nil {
		return nil
	}
	return c.Tenancy.PolicyClaims
}

// EffectiveDeletionGrace returns tenancy.deletion_grace or the default ("30d").
func (c *Config) EffectiveDeletionGrace() string {
	if c == nil || c.Tenancy == nil || c.Tenancy.DeletionGrace == "" {
		return DefaultDeletionGrace
	}
	return c.Tenancy.DeletionGrace
}

// EffectivePermissionSeparator returns PermissionSeparator or the default (":").
func (c *Config) EffectivePermissionSeparator() string {
	if c == nil || c.PermissionSeparator == "" {
		return DefaultPermissionSeparator
	}
	return c.PermissionSeparator
}

// ManagesRoles reports whether Plat5 stores roles, bindings, groups, and creator_role.
func (c *Config) ManagesRoles() bool {
	return len(c.Roles()) > 0
}

// AuthzMode derives the deployment's authorization mode from tenancy roles and authorizer:
// AuthzModeNone ("none"), AuthzModeRBAC ("rbac"), AuthzModeExternalWithRoles ("external_with_roles"),
// or AuthzModeExternal ("external").
func (c *Config) AuthzMode() string {
	if c == nil {
		return AuthzModeNone
	}
	if c.Authorizer != nil {
		if c.ManagesRoles() {
			return AuthzModeExternalWithRoles
		}
		return AuthzModeExternal
	}
	if c.ManagesRoles() {
		return AuthzModeRBAC
	}
	return AuthzModeNone
}

// RootKindOf returns the root kind name of kind's tree, or "" if kind is unknown.
func (c *Config) RootKindOf(kind string) string {
	kinds := c.Kinds()
	if _, ok := kinds[kind]; !ok {
		return ""
	}
	chain := c.Chain(kind)
	if len(chain) == 0 {
		return ""
	}
	return chain[0]
}

// RootKinds returns all root kind names in sorted order.
func (c *Config) RootKinds() []string {
	var out []string
	for name, k := range c.Kinds() {
		if k.Root() {
			out = append(out, name)
		}
	}
	sortStrings(out)
	return out
}

// SubtreeKinds returns all kind names belonging to rootKind's tree in sorted order.
func (c *Config) SubtreeKinds(rootKind string) []string {
	var out []string
	for name := range c.Kinds() {
		if c.RootKindOf(name) == rootKind {
			out = append(out, name)
		}
	}
	sortStrings(out)
	return out
}

// CreatorRoleFor returns the effective creator_role for kind: its root kind's
// creator_role if set, otherwise tenancy.creator_role.
func (c *Config) CreatorRoleFor(kind string) string {
	if rk, ok := c.Kinds()[c.RootKindOf(kind)]; ok && rk.CreatorRole != "" {
		return rk.CreatorRole
	}
	return c.CreatorRole()
}

// Chain returns the chain of kinds from root down to kind, root first.
func (c *Config) Chain(kind string) []string {
	kinds := c.Kinds()
	chain := []string{kind}
	at := kind
	for {
		k, ok := kinds[at]
		if !ok || k.Parent == "" {
			break
		}
		cycle := false
		for _, seen := range chain {
			if seen == k.Parent {
				cycle = true
				break
			}
		}
		if cycle {
			break
		}
		chain = append(chain, k.Parent)
		at = k.Parent
	}
	for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
		chain[i], chain[j] = chain[j], chain[i]
	}
	return chain
}

// NodePath returns the full public path of a node of kind, root first.
func (c *Config) NodePath(kind string) string {
	kinds := c.Kinds()
	var b strings.Builder
	for _, k := range c.Chain(kind) {
		b.WriteString(kinds[k].Path)
	}
	return b.String()
}

// Children returns the child kinds whose parent is kind (in sorted name order).
func (c *Config) Children(kind string) []string {
	var out []string
	for name, k := range c.Kinds() {
		if k.Parent == kind {
			out = append(out, name)
		}
	}
	sortStrings(out)
	return out
}

// Defaults holds deployment-wide service and route defaults.
type Defaults struct {
	RateLimit    StringList `json:"rate_limit,omitempty"`
	Timeouts     Timeouts   `json:"timeouts,omitempty"`
	MaxBodyBytes *uint64    `json:"max_body_bytes,omitempty"`
}

// FilledDefaults is Defaults with Plat5's built-in fallbacks filled in.
type FilledDefaults struct {
	Timeouts     FilledTimeouts
	MaxBodyBytes uint64
}

// Filled returns Defaults with Plat5's built-in fallbacks filled in.
func (d Defaults) Filled() FilledDefaults {
	connect := d.Timeouts.Connect
	if connect == "" {
		connect = DefaultConnectTimeout
	}
	read := d.Timeouts.Read
	if read == "" {
		read = DefaultReadTimeout
	}
	maxBody := DefaultMaxBodyBytes
	if d.MaxBodyBytes != nil {
		maxBody = *d.MaxBodyBytes
	}
	return FilledDefaults{
		Timeouts:     FilledTimeouts{Connect: connect, Read: read},
		MaxBodyBytes: maxBody,
	}
}

// StringList unmarshals either a single JSON string or a JSON array of strings.
type StringList []string

func (s *StringList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*s = nil
		return nil
	}
	if trimmed[0] == '"' {
		var single string
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return err
		}
		*s = []string{single}
		return nil
	}
	var list []string
	if err := json.Unmarshal(trimmed, &list); err != nil {
		return err
	}
	*s = list
	return nil
}

// Timeouts holds optional connect/read duration strings.
type Timeouts struct {
	Connect string `json:"connect,omitempty"`
	Read    string `json:"read,omitempty"`
}

// FilledTimeouts holds fully resolved connect/read duration strings.
type FilledTimeouts struct {
	Connect string `json:"connect"`
	Read    string `json:"read"`
}

// Kind is one node kind in the hierarchy.
type Kind struct {
	Parent         string `json:"parent,omitempty"`
	Path           string `json:"path"`
	ListPermission string `json:"list_permission"`
	BindCreator    *bool  `json:"bind_creator,omitempty"`
	CreatorRole    string `json:"creator_role,omitempty"`
}

// Root reports whether the kind has no parent.
func (k Kind) Root() bool { return k.Parent == "" }

// BindCreatorEnabled reports whether creating a node binds creator_role (default true).
func (k Kind) BindCreatorEnabled() bool {
	return k.BindCreator == nil || *k.BindCreator
}

// Collection returns the literal collection piece: `/projects` for `/projects/{project}`.
func (k Kind) Collection() string {
	if len(k.Path) <= 1 {
		return k.Path
	}
	if idx := strings.IndexByte(k.Path[1:], '/'); idx >= 0 {
		return k.Path[:idx+1]
	}
	return k.Path
}

// Param returns the param name from `/projects/{project}` -> `project`.
func (k Kind) Param() string {
	idx := strings.LastIndexByte(k.Path, '{')
	if idx < 0 {
		return ""
	}
	return strings.TrimSuffix(k.Path[idx+1:], "}")
}

// Prefix returns the kind's permission prefix: ListPermission without `<sep>read`
// when it ends with that suffix, else kindName.
func (k Kind) Prefix(kindName, sep string) string {
	if sep != "" {
		if p, ok := strings.CutSuffix(k.ListPermission, sep+"read"); ok && p != "" {
			return p
		}
	}
	return kindName
}

// MarshalJSON omits bind_creator unless explicitly false (matching served wire format).
func (k Kind) MarshalJSON() ([]byte, error) {
	type wire struct {
		Parent         string `json:"parent,omitempty"`
		Path           string `json:"path"`
		ListPermission string `json:"list_permission"`
		BindCreator    *bool  `json:"bind_creator,omitempty"`
		CreatorRole    string `json:"creator_role,omitempty"`
	}
	w := wire{
		Parent:         k.Parent,
		Path:           k.Path,
		ListPermission: k.ListPermission,
		CreatorRole:    k.CreatorRole,
	}
	if k.BindCreator != nil && !*k.BindCreator {
		f := false
		w.BindCreator = &f
	}
	return json.Marshal(w)
}

// Role is one predefined role definition.
type Role struct {
	DisplayName string   `json:"display_name,omitempty"`
	Description string   `json:"description,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	Includes    []string `json:"includes,omitempty"`
	BindableAt  []string `json:"bindable_at"`
}

// MarshalJSON omits permissions when nil (e.g. external_with_roles mode) and
// ensures bindable_at always marshals as [] rather than null.
func (r Role) MarshalJSON() ([]byte, error) {
	type wire struct {
		DisplayName string    `json:"display_name,omitempty"`
		Description string    `json:"description,omitempty"`
		Permissions *[]string `json:"permissions,omitempty"`
		Includes    []string  `json:"includes,omitempty"`
		BindableAt  []string  `json:"bindable_at"`
	}
	var perms *[]string
	if r.Permissions != nil {
		p := r.Permissions
		perms = &p
	}
	bindable := r.BindableAt
	if bindable == nil {
		bindable = []string{}
	}
	return json.Marshal(wire{
		DisplayName: r.DisplayName,
		Description: r.Description,
		Permissions: perms,
		Includes:    r.Includes,
		BindableAt:  bindable,
	})
}

// CustomRoles represents `custom_roles: bool | { permissions: { ... } }`.
type CustomRoles struct {
	Enabled     bool                      `json:"enabled"`
	Permissions map[string]PermissionMeta `json:"permissions,omitempty"`
}

func (cr *CustomRoles) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*cr = CustomRoles{}
		return nil
	}
	var b bool
	if err := json.Unmarshal(trimmed, &b); err == nil {
		*cr = CustomRoles{Enabled: b}
		return nil
	}
	var obj struct {
		Permissions map[string]PermissionMeta `json:"permissions"`
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&obj); err != nil {
		return err
	}
	*cr = CustomRoles{
		Enabled:     true,
		Permissions: obj.Permissions,
	}
	return nil
}

func (cr CustomRoles) MarshalJSON() ([]byte, error) {
	if !cr.Enabled {
		return []byte("false"), nil
	}
	if len(cr.Permissions) == 0 {
		return []byte("true"), nil
	}
	return json.Marshal(struct {
		Permissions map[string]PermissionMeta `json:"permissions"`
	}{
		Permissions: cr.Permissions,
	})
}

// PermissionMeta describes one permission entry in `custom_roles.permissions`.
type PermissionMeta struct {
	Description string   `json:"description,omitempty"`
	BindableAt  []string `json:"bindable_at,omitempty"`
	Assignable  *bool    `json:"assignable,omitempty"`
}

// AssignableEnabled reports whether the permission is assignable (default true).
func (pm PermissionMeta) AssignableEnabled() bool {
	return pm.Assignable == nil || *pm.Assignable
}

// Authorizer configures external OpenID AuthZEN 1.0 authorization.
type Authorizer struct {
	Mode          string `json:"mode"`
	RolesProperty string `json:"roles_property,omitempty"`
	RequireRoles  *bool  `json:"require_roles,omitempty"`
}

// RequireRolesEnabled reports whether RequireRoles is explicitly true.
func (a *Authorizer) RequireRolesEnabled() bool {
	return a != nil && a.RequireRoles != nil && *a.RequireRoles
}

// Resource is an optional AuthZEN resource override (`{ type, id }`).
type Resource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

func (r Resource) String() string {
	return fmt.Sprintf("resource[%s:%s]", r.Type, r.ID)
}

// TierLimit is a per-tier override inside a rate-limit policy.
type TierLimit struct {
	Requests uint64 `json:"requests"`
	Window   string `json:"window"`
}

// Policy is a named rate-limit policy.
type Policy struct {
	Requests uint64               `json:"requests"`
	Window   string               `json:"window"`
	CountAt  string               `json:"count_at,omitempty"`
	Tiers    map[string]TierLimit `json:"tiers,omitempty"`
}

// BuiltinService configures declarative `identity:` or `audit:` route exposure.
type BuiltinService struct {
	Enabled      bool                    `json:"-"`
	URL          string                  `json:"url,omitempty"`
	Timeouts     Timeouts                `json:"timeouts,omitempty"`
	MaxBodyBytes *uint64                 `json:"max_body_bytes,omitempty"`
	Exclude      []string                `json:"exclude,omitempty"`
	Overrides    map[string]MethodConfig `json:"overrides,omitempty"`
}

func (bs *BuiltinService) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*bs = BuiltinService{}
		return nil
	}
	var b bool
	if err := json.Unmarshal(trimmed, &b); err == nil {
		*bs = BuiltinService{Enabled: b}
		return nil
	}
	type alias struct {
		URL          string                  `json:"url"`
		Timeouts     Timeouts                `json:"timeouts"`
		MaxBodyBytes *uint64                 `json:"max_body_bytes"`
		Exclude      []string                `json:"exclude"`
		Overrides    map[string]MethodConfig `json:"overrides"`
	}
	var obj alias
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&obj); err != nil {
		return err
	}
	*bs = BuiltinService{
		Enabled:      true,
		URL:          obj.URL,
		Timeouts:     obj.Timeouts,
		MaxBodyBytes: obj.MaxBodyBytes,
		Exclude:      obj.Exclude,
		Overrides:    obj.Overrides,
	}
	return nil
}

func (bs BuiltinService) MarshalJSON() ([]byte, error) {
	if !bs.Enabled {
		return []byte("false"), nil
	}
	if bs.URL == "" && bs.Timeouts == (Timeouts{}) && bs.MaxBodyBytes == nil && len(bs.Exclude) == 0 && len(bs.Overrides) == 0 {
		return []byte("true"), nil
	}
	type wire struct {
		URL          string                  `json:"url,omitempty"`
		Timeouts     *Timeouts               `json:"timeouts,omitempty"`
		MaxBodyBytes *uint64                 `json:"max_body_bytes,omitempty"`
		Exclude      []string                `json:"exclude,omitempty"`
		Overrides    map[string]MethodConfig `json:"overrides,omitempty"`
	}
	w := wire{
		URL:          bs.URL,
		MaxBodyBytes: bs.MaxBodyBytes,
		Exclude:      bs.Exclude,
		Overrides:    bs.Overrides,
	}
	if bs.Timeouts != (Timeouts{}) {
		t := bs.Timeouts
		w.Timeouts = &t
	}
	return json.Marshal(w)
}

// Service is one user-configured upstream service.
type Service struct {
	URL          string           `json:"url"`
	Timeouts     Timeouts         `json:"timeouts,omitempty"`
	MaxBodyBytes *uint64          `json:"max_body_bytes,omitempty"`
	Scopes       map[string]Scope `json:"scopes"`
}

// Scope groups routes sharing a scope (a kind name, `user`, or `public`).
type Scope struct {
	PathPrefix     string  `json:"path_prefix,omitempty"`
	UpstreamPrefix string  `json:"upstream_prefix,omitempty"`
	Routes         []Route `json:"routes"`
}

// Route is one unexpanded route declaration in a service scope.
type Route struct {
	PathPrefix            *string     `json:"path_prefix,omitempty"`
	Path                  string      `json:"path"`
	Upstream              string      `json:"upstream,omitempty"`
	Methods               Methods     `json:"methods"`
	Permissions           *Required   `json:"permissions,omitempty"`
	CredentialPermissions *StringList `json:"credential_permissions,omitempty"`
	RateLimit             *RateLimit  `json:"rate_limit,omitempty"`
	Audit                 *bool       `json:"audit,omitempty"`
	AllowDeleted          *bool       `json:"allow_deleted,omitempty"`
	RequireJWT            *bool       `json:"require_jwt,omitempty"`
	Resource              *Resource   `json:"resource,omitempty"`
}

// Methods is either a list of verbs or a map of verb -> optional MethodConfig.
type Methods struct {
	List []string
	Map  map[string]*MethodConfig
}

func (m *Methods) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return fmt.Errorf("methods is required")
	}
	if trimmed[0] == '[' {
		var list []string
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return err
		}
		m.List = list
		m.Map = nil
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return err
	}
	out := make(map[string]*MethodConfig, len(raw))
	for verb, val := range raw {
		vt := bytes.TrimSpace(val)
		if len(vt) == 0 || bytes.Equal(vt, []byte("null")) {
			out[verb] = nil
			continue
		}
		var mc MethodConfig
		dec := json.NewDecoder(bytes.NewReader(vt))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&mc); err != nil {
			return err
		}
		out[verb] = &mc
	}
	m.List = nil
	m.Map = out
	return nil
}

func (m Methods) MarshalJSON() ([]byte, error) {
	if m.Map != nil {
		return json.Marshal(m.Map)
	}
	if m.List != nil {
		return json.Marshal(m.List)
	}
	return []byte("[]"), nil
}

// MethodConfig holds per-verb overrides on a route (or built-in override).
type MethodConfig struct {
	Permissions           *Required   `json:"permissions,omitempty"`
	CredentialPermissions *StringList `json:"credential_permissions,omitempty"`
	RateLimit             *RateLimit  `json:"rate_limit,omitempty"`
	Audit                 *bool       `json:"audit,omitempty"`
	RequireJWT            *bool       `json:"require_jwt,omitempty"`
	Resource              *Resource   `json:"resource,omitempty"`
}

// Required is either `any_member` or a non-empty list of permission strings.
type Required struct {
	AnyMember   bool
	Permissions []string
}

func (r *Required) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*r = Required{}
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		if s == AnyMember {
			*r = Required{AnyMember: true}
		} else {
			*r = Required{Permissions: []string{s}}
		}
		return nil
	}
	var list []string
	if err := json.Unmarshal(trimmed, &list); err != nil {
		return err
	}
	*r = Required{Permissions: list}
	return nil
}

func (r Required) MarshalJSON() ([]byte, error) {
	if r.AnyMember {
		return json.Marshal(AnyMember)
	}
	perms := r.Permissions
	if perms == nil {
		perms = []string{}
	}
	return json.Marshal(perms)
}

func (r Required) String() string {
	if r.AnyMember {
		return AnyMember
	}
	return strings.Join(r.Permissions, ", ")
}

// RateLimit is either `false` (disabled) or a non-empty list of policy names.
type RateLimit struct {
	Off      bool
	Policies []string
}

func (rl *RateLimit) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*rl = RateLimit{}
		return nil
	}
	var b bool
	if err := json.Unmarshal(trimmed, &b); err == nil {
		if b {
			return fmt.Errorf("rate_limit must be a policy name, list of policies, or false")
		}
		*rl = RateLimit{Off: true}
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*rl = RateLimit{Policies: []string{s}}
		return nil
	}
	var list []string
	if err := json.Unmarshal(trimmed, &list); err != nil {
		return err
	}
	*rl = RateLimit{Policies: list}
	return nil
}

func (rl RateLimit) MarshalJSON() ([]byte, error) {
	if rl.Off {
		return []byte("false"), nil
	}
	return json.Marshal(rl.Policies)
}

// ExpandedRoute is one concrete method+path route served to the gateway.
type ExpandedRoute struct {
	Path                  string    `json:"path"`
	Method                string    `json:"method"`
	Scope                 string    `json:"scope"`
	Upstream              string    `json:"upstream"`
	Permissions           *Required `json:"permissions"`
	CredentialPermissions []string  `json:"credential_permissions,omitempty"`
	RateLimit             []string  `json:"rate_limit"`
	Audit                 bool      `json:"audit"`
	AllowDeleted          bool      `json:"allow_deleted"`
	RequireJWT            bool      `json:"require_jwt,omitempty"`
	Resource              *Resource `json:"resource,omitempty"`
	// At is the field path where this route was declared (for error reporting).
	At string `json:"-"`
}

// ExpandedService is one service served to the gateway.
type ExpandedService struct {
	URL          string          `json:"url"`
	Timeouts     FilledTimeouts  `json:"timeouts"`
	MaxBodyBytes uint64          `json:"max_body_bytes"`
	Routes       []ExpandedRoute `json:"routes"`
	// Builtin marks services expanded from top-level `identity:` / `audit:`.
	Builtin bool `json:"-"`
}

// ServiceCatalogRoute is one entry in `GET /internal/services`.
type ServiceCatalogRoute struct {
	Method      string    `json:"method"`
	Upstream    string    `json:"upstream"`
	Scope       string    `json:"scope"`
	NodeParam   string    `json:"node_param,omitempty"`
	UserParam   string    `json:"user_param,omitempty"`
	Permissions *Required `json:"permissions,omitempty"`
}

// ServiceCatalogEntry is one service entry in `GET /internal/services`.
type ServiceCatalogEntry struct {
	URL      string                `json:"url"`
	Timeouts FilledTimeouts        `json:"timeouts"`
	Builtin  bool                  `json:"builtin,omitempty"`
	Routes   []ServiceCatalogRoute `json:"routes"`
}
