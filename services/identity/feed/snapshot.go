// Package feed is identity's copy of the deployment's config: the control
// plane's GET /internal/identity, swapped whole on each change.
package feed

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/plat5dev/plat5/identity/metrics"
)

const (
	defaultDeletionGrace = 30 * 24 * time.Hour
	maxDurationSecs      = 36_500 * 86_400 // 100 years, safely inside int64 ns (~292y)
)

// supportedFeatures lists every required_features capability this identity build implements (B-1).
var supportedFeatures = map[string]bool{
	"authorizer_require_roles": true,
	"optional_tenancy":         true,
	"per_root_creator_role":    true,
	"policy_claims":            true,
}

// Authorizer is the deployment-wide external OpenID AuthZEN 1.0 PDP wiring
// loaded from process environment (`AUTHORIZER_*`) plus snapshot policy
// settings (`roles_property`, `require_roles` when `roles` is also configured).
type Authorizer struct {
	URL           string
	Timeout       time.Duration
	Token         string
	AuthScheme    string
	RolesProperty string
	RequireRoles  bool
}

// Snapshot is one revision of the config. Read it once per request or sweep,
// so one piece of work sees one config.
type Snapshot struct {
	Revision       int64
	AuthzMode      string
	DeletionGrace  time.Duration
	ReservedSlugs  map[string]bool
	PolicyClaims   map[string]bool
	Kinds          map[string]Kind
	Roles          map[string]Role
	CreatorRole    string
	CustomRoles    bool
	Permissions    map[string]PermissionMeta
	RateLimitTiers map[string]bool
	Authorizer     *Authorizer

	roleIdxOnce   sync.Once
	bindableKinds []string
	bindableRoles []string
	wildcardKinds []string
	wildcardRoles []string
	grantByPerm   map[string]kindRolePairs
}

type kindRolePairs struct {
	kinds []string
	roles []string
}

func (s *Snapshot) ensureRoleIndices() {
	s.roleIdxOnce.Do(s.rebuildRoleIndices)
}

func (s *Snapshot) ExternalAuthz() bool {
	return s != nil && s.Authorizer != nil
}

func (s *Snapshot) ManagesRoles() bool {
	return s != nil && len(s.Roles) > 0
}

func (s *Snapshot) RequireRoles() bool {
	return s != nil && s.Authorizer != nil && s.Authorizer.RequireRoles
}

// RootKindOf returns the root kind name of kind's tree, or "" if unknown.
func (s *Snapshot) RootKindOf(kind string) string {
	if s == nil {
		return ""
	}
	cur := kind
	for steps := 0; steps <= len(s.Kinds); steps++ {
		k, ok := s.Kinds[cur]
		if !ok {
			return ""
		}
		if k.IsRoot() {
			return cur
		}
		cur = k.Parent
	}
	return ""
}

// SubtreeKinds returns the set of kind names belonging to rootKind's tree
// (including rootKind itself), or nil if rootKind is not a root kind.
func (s *Snapshot) SubtreeKinds(rootKind string) map[string]bool {
	if s == nil {
		return nil
	}
	if rk, ok := s.Kinds[rootKind]; !ok || !rk.IsRoot() {
		return nil
	}
	out := make(map[string]bool)
	for name := range s.Kinds {
		if s.RootKindOf(name) == rootKind {
			out[name] = true
		}
	}
	return out
}

// CreatorRoleFor returns the effective creator_role for a node of kind,
// checking the kind's root kind override before falling back to top-level creator_role.
func (s *Snapshot) CreatorRoleFor(kind string) string {
	if s == nil {
		return ""
	}
	if rootKind := s.RootKindOf(kind); rootKind != "" {
		if rk, ok := s.Kinds[rootKind]; ok && rk.CreatorRole != "" {
			return rk.CreatorRole
		}
	}
	return s.CreatorRole
}

func (s *Snapshot) BindablePairs() (kinds, roles []string) {
	if s == nil {
		return []string{}, []string{}
	}
	s.ensureRoleIndices()
	if len(s.bindableKinds) == 0 {
		return []string{}, []string{}
	}
	return s.bindableKinds, s.bindableRoles
}

func (s *Snapshot) GrantingPairs(permission string) (kinds, roles []string) {
	if s == nil {
		return []string{}, []string{}
	}
	s.ensureRoleIndices()
	p, ok := s.grantByPerm[permission]
	if !ok {
		if len(s.wildcardKinds) == 0 {
			return []string{}, []string{}
		}
		return s.wildcardKinds, s.wildcardRoles
	}
	if len(s.wildcardKinds) == 0 {
		return p.kinds, p.roles
	}
	k := make([]string, 0, len(p.kinds)+len(s.wildcardKinds))
	r := make([]string, 0, len(p.roles)+len(s.wildcardRoles))
	k = append(k, p.kinds...)
	k = append(k, s.wildcardKinds...)
	r = append(r, p.roles...)
	r = append(r, s.wildcardRoles...)
	return k, r
}

func (s *Snapshot) rebuildRoleIndices() {
	slugs := s.RoleSlugs()
	var bKinds, bRoles, wKinds, wRoles []string
	byPerm := map[string]kindRolePairs{}
	for _, slug := range slugs {
		role := s.Roles[slug]
		hasWildcard := false
		for _, perm := range role.Permissions {
			if perm == "*" {
				hasWildcard = true
				break
			}
		}
		for _, k := range role.BindableAt {
			bKinds = append(bKinds, k)
			bRoles = append(bRoles, slug)
			if hasWildcard {
				wKinds = append(wKinds, k)
				wRoles = append(wRoles, slug)
			} else {
				for _, perm := range role.Permissions {
					p := byPerm[perm]
					p.kinds = append(p.kinds, k)
					p.roles = append(p.roles, slug)
					byPerm[perm] = p
				}
			}
		}
	}
	s.bindableKinds = bKinds
	s.bindableRoles = bRoles
	s.wildcardKinds = wKinds
	s.wildcardRoles = wRoles
	s.grantByPerm = byPerm
}

type PermissionMeta struct {
	Description string
	BindableAt  []string
	Assignable  bool
}

func (s *Snapshot) PermissionCatalog() map[string]PermissionMeta {
	if s == nil || len(s.Permissions) == 0 {
		return map[string]PermissionMeta{}
	}
	return s.Permissions
}

type Role struct {
	Slug          string
	DisplayName   string
	Description   string
	Permissions   []string
	ExpandedRoles []string
	BindableAt    []string
}

func (r Role) BindableAtKind(kind string) bool {
	for _, k := range r.BindableAt {
		if k == kind {
			return true
		}
	}
	return false
}

func (s *Snapshot) Role(slug string) (Role, bool) {
	r, ok := s.Roles[slug]
	return r, ok
}

func (s *Snapshot) RoleSlugs() []string {
	out := make([]string, 0, len(s.Roles))
	for slug := range s.Roles {
		out = append(out, slug)
	}
	sort.Strings(out)
	return out
}

type Kind struct {
	Name           string
	Parent         string
	ListPermission string
	BindCreator    bool
	CreatorRole    string
}

func (s *Snapshot) Kind(name string) (Kind, bool) {
	k, ok := s.Kinds[name]
	return k, ok
}

func (k Kind) IsRoot() bool {
	return k.Parent == ""
}

var (
	kindNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	durationRe = regexp.MustCompile(`^([1-9][0-9]{0,8})([smhd])$`)
)

type wireAuthorizer struct {
	Mode          string `json:"mode"`
	RolesProperty string `json:"roles_property"`
	RequireRoles  bool   `json:"require_roles"`
}

type wireKind struct {
	Parent         string `json:"parent"`
	ListPermission string `json:"list_permission"`
	BindCreator    *bool  `json:"bind_creator"`
	CreatorRole    string `json:"creator_role"`
}

type wireRole struct {
	DisplayName string   `json:"display_name"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
	Includes    []string `json:"includes"`
	BindableAt  []string `json:"bindable_at"`
}

type wirePermissionMeta struct {
	Description string   `json:"description"`
	BindableAt  []string `json:"bindable_at"`
	Assignable  *bool    `json:"assignable"`
}

type wireCustomRoles struct {
	Permissions map[string]wirePermissionMeta `json:"permissions"`
}

type wireSnapshot struct {
	Revision          int64                         `json:"revision"`
	RequiredFeatures  []string                      `json:"required_features"`
	DeletionGrace     string                        `json:"deletion_grace"`
	ReservedSlugs     []string                      `json:"reserved_slugs"`
	PolicyClaims      []string                      `json:"policy_claims"`
	Kinds             map[string]wireKind           `json:"kinds"`
	Roles             map[string]wireRole           `json:"roles"`
	CreatorRole       string                        `json:"creator_role"`
	CustomRoles       *wireCustomRoles              `json:"custom_roles"`
	PermissionCatalog map[string]wirePermissionMeta `json:"permission_catalog"`
	RateLimitTiers    []string                      `json:"rate_limit_tiers"`
	Authorizer        *wireAuthorizer               `json:"authorizer"`
}

// Parse reads a feed body without process-environment authorizer wiring.
func Parse(body []byte) (*Snapshot, error) {
	return ParseWithAuthorizer(body, nil)
}

// ParseWithAuthorizer reads a feed body and resolves optional external
// authorizer mode against the process-environment PDP wiring (AUTHORIZER_*).
func ParseWithAuthorizer(body []byte, envAuthz *Authorizer) (*Snapshot, error) {
	var w wireSnapshot
	if err := json.Unmarshal(body, &w); err != nil {
		return nil, err
	}
	for _, feat := range w.RequiredFeatures {
		if !supportedFeatures[feat] {
			return nil, fmt.Errorf("required_features: unsupported feature %q; upgrade identity before activating this revision", feat)
		}
	}
	grace := defaultDeletionGrace
	if w.DeletionGrace != "" {
		var err error
		grace, err = ParseDuration(w.DeletionGrace)
		if err != nil {
			return nil, fmt.Errorf("deletion_grace: %w", err)
		}
	}
	catalogWire := w.PermissionCatalog
	if len(catalogWire) == 0 && w.CustomRoles != nil {
		catalogWire = w.CustomRoles.Permissions
	}
	s := &Snapshot{
		Revision:       w.Revision,
		DeletionGrace:  grace,
		ReservedSlugs:  make(map[string]bool, len(w.ReservedSlugs)),
		PolicyClaims:   make(map[string]bool, len(w.PolicyClaims)),
		Kinds:          make(map[string]Kind, len(w.Kinds)),
		CreatorRole:    w.CreatorRole,
		CustomRoles:    w.CustomRoles != nil,
		Permissions:    make(map[string]PermissionMeta, len(catalogWire)),
		RateLimitTiers: make(map[string]bool, len(w.RateLimitTiers)),
	}
	for _, tier := range w.RateLimitTiers {
		if t := strings.TrimSpace(tier); t != "" {
			s.RateLimitTiers[t] = true
		}
	}
	for _, claim := range w.PolicyClaims {
		if c := strings.TrimSpace(claim); c != "" {
			s.PolicyClaims[c] = true
		}
	}
	if w.Authorizer != nil {
		if w.Authorizer.Mode != "authzen" {
			return nil, fmt.Errorf("authorizer.mode: unsupported mode %q", w.Authorizer.Mode)
		}
		if envAuthz == nil {
			return nil, fmt.Errorf("snapshot enables external authorizer (mode: authzen) but AUTHORIZER_URL is not set")
		}
		a := *envAuthz
		a.RolesProperty = strings.TrimSpace(w.Authorizer.RolesProperty)
		a.RequireRoles = w.Authorizer.RequireRoles
		s.Authorizer = &a
	}
	for perm, wm := range catalogWire {
		if perm == "*" {
			continue
		}
		bindable := append([]string(nil), wm.BindableAt...)
		sort.Strings(bindable)
		s.Permissions[perm] = PermissionMeta{
			Description: wm.Description,
			BindableAt:  bindable,
			Assignable:  wm.Assignable == nil || *wm.Assignable,
		}
	}
	for _, slug := range w.ReservedSlugs {
		s.ReservedSlugs[slug] = true
	}
	for name, wk := range w.Kinds {
		if !kindNameRe.MatchString(name) {
			return nil, fmt.Errorf("kinds: %q is not a kind name", name)
		}
		if wk.ListPermission == "" {
			return nil, fmt.Errorf("kinds.%s.list_permission: missing", name)
		}
		s.Kinds[name] = Kind{
			Name:           name,
			Parent:         wk.Parent,
			ListPermission: wk.ListPermission,
			BindCreator:    wk.BindCreator == nil || *wk.BindCreator,
			CreatorRole:    wk.CreatorRole,
		}
	}
	for name, k := range s.Kinds {
		if _, ok := s.Kinds[k.Parent]; !k.IsRoot() && !ok {
			return nil, fmt.Errorf("kinds.%s.parent: no kind %q", name, k.Parent)
		}
		if k.CreatorRole != "" && !k.IsRoot() {
			return nil, fmt.Errorf("kinds.%s.creator_role: creator_role can only be set on a root kind", name)
		}
	}
	// Reject cycles in kind parent chains so recursive tree walks always terminate.
	for name := range s.Kinds {
		visited := map[string]bool{name: true}
		cur := s.Kinds[name]
		for !cur.IsRoot() {
			if visited[cur.Parent] {
				return nil, fmt.Errorf("kinds.%s.parent: cycle detected involving %q", name, cur.Parent)
			}
			visited[cur.Parent] = true
			cur = s.Kinds[cur.Parent]
		}
	}
	if len(s.Kinds) == 0 {
		if len(w.Roles) > 0 {
			return nil, fmt.Errorf("roles: requires kinds")
		}
		if w.CreatorRole != "" {
			return nil, fmt.Errorf("creator_role: requires kinds")
		}
		if w.CustomRoles != nil {
			return nil, fmt.Errorf("custom_roles: requires kinds")
		}
	}
	inferredMode := "none"
	if len(s.Kinds) > 0 {
		inferredMode = "rbac"
	}
	if s.Authorizer != nil {
		if w.CustomRoles != nil || len(w.PermissionCatalog) > 0 {
			return nil, fmt.Errorf("authorizer: cannot be combined with custom_roles or permission_catalog")
		}
		if len(w.Roles) == 0 {
			inferredMode = "external"
			if w.CreatorRole != "" {
				return nil, fmt.Errorf("authorizer: creator_role cannot be set without roles")
			}
			for name, k := range s.Kinds {
				if k.CreatorRole != "" {
					return nil, fmt.Errorf("kinds.%s.creator_role: cannot be set without roles", name)
				}
			}
			if s.Authorizer.RolesProperty != "" {
				return nil, fmt.Errorf("authorizer.roles_property: requires roles")
			}
			if s.Authorizer.RequireRoles {
				return nil, fmt.Errorf("authorizer.require_roles: requires roles")
			}
		} else {
			inferredMode = "external_with_roles"
			for name, k := range s.Kinds {
				if k.BindCreator && s.CreatorRoleFor(name) == "" {
					return nil, fmt.Errorf("creator_role: required when roles is configured")
				}
			}
			for slug, wr := range w.Roles {
				if len(wr.Permissions) > 0 {
					return nil, fmt.Errorf("roles.%s.permissions: cannot be set when authorizer is configured", slug)
				}
			}
			if s.Authorizer.RolesProperty == "" {
				s.Authorizer.RolesProperty = "roles"
			}
			parts := strings.Split(s.Authorizer.RolesProperty, ".")
			for _, seg := range parts {
				if seg == "" {
					return nil, fmt.Errorf("authorizer.roles_property %q must be a dot-separated property path", s.Authorizer.RolesProperty)
				}
			}
			if raw := s.Authorizer.RolesProperty; raw == "root_id" || raw == "member_type" {
				return nil, fmt.Errorf("authorizer.roles_property: cannot collide with reserved subject property %q", raw)
			}
		}
	}
	s.AuthzMode = inferredMode
	roles, err := resolveRoles(w.Roles)
	if err != nil {
		return nil, err
	}
	s.Roles = roles
	s.ensureRoleIndices()
	return s, nil
}

func resolveRoles(wire map[string]wireRole) (map[string]Role, error) {
	out := make(map[string]Role, len(wire))
	for slug, wr := range wire {
		granted := map[string]bool{}
		seen := map[string]bool{}
		var walk func(slug string) error
		walk = func(slug string) error {
			if seen[slug] {
				return nil
			}
			seen[slug] = true
			r, ok := wire[slug]
			if !ok {
				return fmt.Errorf("roles: an included role %q isn't in the config", slug)
			}
			for _, p := range r.Permissions {
				granted[p] = true
			}
			for _, inc := range r.Includes {
				if err := walk(inc); err != nil {
					return err
				}
			}
			return nil
		}
		if err := walk(slug); err != nil {
			return nil, err
		}
		perms := make([]string, 0, len(granted))
		for p := range granted {
			perms = append(perms, p)
		}
		sort.Strings(perms)
		expanded := make([]string, 0, len(seen))
		for s := range seen {
			expanded = append(expanded, s)
		}
		sort.Strings(expanded)
		out[slug] = Role{
			Slug:          slug,
			DisplayName:   strings.TrimSpace(wr.DisplayName),
			Description:   strings.TrimSpace(wr.Description),
			Permissions:   perms,
			ExpandedRoles: expanded,
			BindableAt:    wr.BindableAt,
		}
	}
	return out, nil
}

func ParseDuration(v string) (time.Duration, error) {
	m := durationRe.FindStringSubmatch(v)
	if m == nil {
		return 0, fmt.Errorf("%q is not a duration", v)
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%q is not a duration", v)
	}
	mult := map[string]int64{"s": 1, "m": 60, "h": 3600, "d": 86_400}[m[2]]
	if n > maxDurationSecs/mult {
		return 0, fmt.Errorf("%q exceeds maximum duration (36500d)", v)
	}
	return time.Duration(n*mult) * time.Second, nil
}

// Source holds the current snapshot. Nil until the first one is stored.
type Source struct {
	cur     atomic.Pointer[Snapshot]
	mu      sync.Mutex
	changed chan struct{}
}

func Static(s *Snapshot) *Source {
	src := &Source{}
	src.Store(s)
	return src
}

func (src *Source) Store(s *Snapshot) {
	if s == nil {
		return
	}
	src.cur.Store(s)
	metrics.SetConfigRevision(s.Revision)
	src.mu.Lock()
	if src.changed != nil {
		close(src.changed)
		src.changed = nil
	}
	src.mu.Unlock()
}

func (src *Source) Changed() <-chan struct{} {
	src.mu.Lock()
	defer src.mu.Unlock()
	if src.changed == nil {
		src.changed = make(chan struct{})
	}
	return src.changed
}

func (src *Source) Current() *Snapshot {
	return src.cur.Load()
}

func (src *Source) Loaded() bool {
	return src.cur.Load() != nil
}

func (src *Source) Revision() int64 {
	if s := src.cur.Load(); s != nil {
		return s.Revision
	}
	return 0
}
