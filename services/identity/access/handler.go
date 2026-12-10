package access

import (
	"encoding/json"
	"fmt"

	"github.com/gofiber/fiber/v3"

	"github.com/plat5dev/plat5/identity/errors"
	"github.com/plat5dev/plat5/identity/feed"
	"github.com/plat5dev/plat5/identity/internal/httpx"
	"github.com/plat5dev/plat5/identity/internal/id"
	"github.com/plat5dev/plat5/identity/metrics"
)

// MaxEvaluations is the most items one POST /access/v1/evaluations takes.
const MaxEvaluations = 100

// Evaluation semantics (AuthZEN 1.0, section 7.1.2.1).
const (
	ExecuteAll          = "execute_all"
	DenyOnFirstDeny     = "deny_on_first_deny"
	PermitOnFirstPermit = "permit_on_first_permit"
)

// Handler serves identity's internal decision APIs: admit on /internal and
// AuthZEN evaluation and resource search on /access/v1.
type Handler struct {
	store *Store
	src   *feed.Source
}

func NewHandler(store *Store, src *feed.Source) *Handler {
	return &Handler{store: store, src: src}
}

// MountInternal serves admit on the internal port
// (docs/reference/api/internal.md#admit).
func (h *Handler) MountInternal(r fiber.Router) {
	r.Post("/admit", h.Admit)
}

// MountAccess serves AuthZEN's access evaluation and resource search APIs on
// the internal port, at /access/v1 (docs/reference/api/internal.md#access-evaluation).
func (h *Handler) MountAccess(r fiber.Router) {
	r.Post("/evaluation", h.Evaluation)
	r.Post("/evaluations", h.Evaluations)
	r.Post("/search/resource", h.SearchResource)
}

// --- admit ---

type AdmitRequest struct {
	Credential *string `json:"credential"`
	IdP        *struct {
		Issuer      string              `json:"issuer"`
		Subject     string              `json:"subject"`
		Name        *string             `json:"name"`
		Email       *string             `json:"email"`
		EmailSynced bool                `json:"email_synced"`
		Scopes      *[]string           `json:"scopes"`
		Claims      map[string][]string `json:"claims"`
	} `json:"idp"`
	Chain []struct {
		Kind string `json:"kind"`
		Ref  string `json:"ref"`
	} `json:"chain"`
	AllowDeleted bool `json:"allow_deleted"`
}

type AdmitNode struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// AdmitResponse has every field in every answer: the gateway reads a missing
// one as identity failing.
type AdmitResponse struct {
	Valid                 bool        `json:"valid"`
	KeyID                 *string     `json:"key_id"`
	KeyType               *string     `json:"key_type"`
	JWTAuthenticated      bool        `json:"jwt_authenticated"`
	AllowedCIDRs          []string    `json:"allowed_cidrs"`
	RootAllowedCIDRs      []string    `json:"root_allowed_cidrs"`
	Nodes                 []AdmitNode `json:"nodes"`
	MemberID              *string     `json:"member_id"`
	MemberType            *string     `json:"member_type"`
	UserID                *string     `json:"user_id"`
	Permissions           []string    `json:"permissions"`
	Roles                 []string    `json:"roles"`
	CredentialPermissions *[]string   `json:"credential_permissions"`
	AllowedRoots          *[]string   `json:"allowed_roots"`
	RateLimitTier         *string     `json:"rate_limit_tier"`
	ExpiresAt             *string     `json:"expires_at"`
	InvalidationCursor    string      `json:"invalidation_cursor"`
	ConfigRevision        int64       `json:"config_revision"`
}

func (h *Handler) Admit(c fiber.Ctx) error {
	var req AdmitRequest
	if err := httpx.InternalBody(c, &req); err != nil {
		return err
	}
	in := AdmitInput{
		Credential:   req.Credential,
		AllowDeleted: req.AllowDeleted,
	}
	if req.IdP != nil {
		claims := &IdPClaims{
			Issuer:       req.IdP.Issuer,
			Subject:      req.IdP.Subject,
			Name:         req.IdP.Name,
			Email:        req.IdP.Email,
			EmailSynced:  req.IdP.EmailSynced,
			PolicyClaims: req.IdP.Claims,
		}
		if req.IdP.Scopes != nil {
			claims.HasScopes = true
			claims.Scopes = *req.IdP.Scopes
		}
		in.IdP = claims
	}
	for _, ref := range req.Chain {
		in.Chain = append(in.Chain, ChainRef{Kind: ref.Kind, Ref: ref.Ref})
	}
	a, err := h.store.Admit(c.Context(), h.src.Current(), in)
	if err != nil {
		return httpx.MapDB(c.Context(), err, "failed to admit", httpx.DBErr{})
	}
	return c.JSON(admitResponse(a))
}

func admitResponse(a *Admitted) AdmitResponse {
	out := AdmitResponse{
		Valid:                 a.Valid,
		KeyID:                 nullable(a.KeyID),
		KeyType:               nullable(a.KeyType),
		JWTAuthenticated:      a.JWTAuthenticated,
		AllowedCIDRs:          a.AllowedCIDRs,
		RootAllowedCIDRs:      a.RootAllowedCIDRs,
		Nodes:                 make([]AdmitNode, 0, len(a.Nodes)),
		MemberID:              nullable(a.MemberID),
		MemberType:            nullable(a.MemberType),
		UserID:                nullable(a.UserID),
		Permissions:           a.Permissions,
		Roles:                 a.Roles,
		CredentialPermissions: a.CredentialPermissions,
		AllowedRoots:          a.AllowedRoots,
		RateLimitTier:         a.RateLimitTier,
		ExpiresAt:             httpx.FormatTimePtr(a.ExpiresAt),
		InvalidationCursor:    a.InvalidationCursor.String(),
		ConfigRevision:        a.ConfigRevision,
	}
	if out.AllowedCIDRs == nil {
		out.AllowedCIDRs = []string{}
	}
	if out.RootAllowedCIDRs == nil {
		out.RootAllowedCIDRs = []string{}
	}
	if out.Permissions == nil {
		out.Permissions = []string{}
	}
	if out.Roles == nil {
		out.Roles = []string{}
	}
	for _, n := range a.Nodes {
		out.Nodes = append(out.Nodes, AdmitNode(n))
	}
	return out
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// --- AuthZEN evaluation & resource search ---

type decisionResponse struct {
	Decision bool `json:"decision"`
}

type evaluationsResponse struct {
	Evaluations []decisionResponse `json:"evaluations"`
}

type searchResourceItem struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type searchPageResponse struct {
	NextToken string `json:"next_token"`
}

type searchResourceResponse struct {
	All     bool                 `json:"all,omitempty"`
	Results []searchResourceItem `json:"results"`
	Page    *searchPageResponse  `json:"page,omitempty"`
}

// Evaluation is POST /access/v1/evaluation: one decision.
func (h *Handler) Evaluation(c fiber.Ctx) error {
	echoRequestID(c)
	body, err := readBody(c)
	if err != nil {
		return err
	}
	e, err := readEvaluation(body, "")
	if err != nil {
		return err
	}
	return h.one(c, e)
}

// Evaluations is POST /access/v1/evaluations: a batch, with the top-level
// subject, action and resource as defaults. Without items it's one decision.
func (h *Handler) Evaluations(c fiber.Ctx) error {
	echoRequestID(c)
	body, err := readBody(c)
	if err != nil {
		return err
	}
	defaults, err := readEvaluation(body, "")
	if err != nil {
		return err
	}
	semantic, err := readSemantic(body["options"])
	if err != nil {
		return err
	}
	items, err := readItems(body["evaluations"])
	if err != nil {
		return err
	}
	if len(items) == 0 {
		return h.one(c, defaults)
	}
	evals := make([]Evaluation, len(items))
	for i, raw := range items {
		path := fmt.Sprintf("evaluations[%d]", i)
		obj, err := objectAt(raw, path)
		if err != nil {
			return err
		}
		e, err := readEvaluation(obj, path+".")
		if err != nil {
			return err
		}
		if evals[i], err = e.or(defaults).complete(path); err != nil {
			return err
		}
	}
	decisions, err := h.evaluate(c, evals, semantic)
	if err != nil {
		return err
	}
	out := evaluationsResponse{Evaluations: make([]decisionResponse, len(decisions))}
	for i, d := range decisions {
		out.Evaluations[i] = decisionResponse{Decision: d}
	}
	return c.JSON(out)
}

// SearchResource is POST /access/v1/search/resource: which live nodes of a kind
// a member holds a permission on, under scope (or their root).
func (h *Handler) SearchResource(c fiber.Ctx) error {
	echoRequestID(c)
	body, err := readBody(c)
	if err != nil {
		return err
	}
	in, err := readResourceSearch(body)
	if err != nil {
		return err
	}
	res, err := h.store.SearchResources(c.Context(), h.src.Current(), in)
	if err != nil {
		return httpx.MapDB(c.Context(), err, "failed to search accessible resources", httpx.DBErr{})
	}
	out := searchResourceResponse{
		All:     res.All,
		Results: make([]searchResourceItem, 0, len(res.NodeIDs)),
	}
	for _, nodeID := range res.NodeIDs {
		out.Results = append(out.Results, searchResourceItem{Type: in.Kind, ID: nodeID})
	}
	if res.NextToken != "" {
		out.Page = &searchPageResponse{NextToken: res.NextToken}
	}
	return c.JSON(out)
}

func readResourceSearch(obj map[string]json.RawMessage) (ResourceSearch, error) {
	var in ResourceSearch
	in.Limit = DefaultSearchLimit

	s, err := objectAt(obj["subject"], "subject")
	if err != nil {
		return in, err
	}
	if s == nil {
		return in, badRequest("subject is required.")
	}
	typ, err := stringAt(s, "subject.type")
	if err != nil {
		return in, err
	}
	if typ != "member" {
		return in, badRequest("subject.type must be \"member\".")
	}
	in.MemberID, err = idAt(s, "subject.id", "a member id")
	if err != nil {
		return in, err
	}

	r, err := objectAt(obj["resource"], "resource")
	if err != nil {
		return in, err
	}
	if r == nil {
		return in, badRequest("resource is required.")
	}
	in.Kind, err = stringAt(r, "resource.type")
	if err != nil {
		return in, err
	}
	if in.Kind == "" {
		return in, badRequest("resource.type must be a kind name.")
	}

	a, err := objectAt(obj["action"], "action")
	if err != nil {
		return in, err
	}
	if a == nil {
		return in, badRequest("action is required.")
	}
	in.Permission, err = stringAt(a, "action.name")
	if err != nil {
		return in, err
	}
	if in.Permission == "" {
		return in, badRequest("action.name must be a permission.")
	}

	if sc, err := objectAt(obj["scope"], "scope"); err != nil {
		return in, err
	} else if sc != nil {
		in.ScopeNodeID, err = idAt(sc, "scope.node_id", "a node id")
		if err != nil {
			return in, err
		}
	}

	if pg, err := objectAt(obj["page"], "page"); err != nil {
		return in, err
	} else if pg != nil {
		if raw := pg["limit"]; !absent(raw) {
			var n int
			if err := json.Unmarshal(raw, &n); err != nil {
				return in, badRequest("page.limit must be an integer.")
			}
			if n < 1 || n > MaxSearchLimit {
				return in, badRequest("page.limit must be between 1 and %d.", MaxSearchLimit)
			}
			in.Limit = n
		}
		if raw := pg["token"]; !absent(raw) {
			tok, err := stringAt(pg, "page.token")
			if err != nil {
				return in, err
			}
			if tok != "" {
				if !id.Valid(tok) {
					return in, badRequest("page.token must be a node id.")
				}
				in.After = tok
			}
		}
	}
	if opts, err := objectAt(obj["options"], "options"); err != nil {
		return in, err
	} else if opts != nil {
		if raw := opts["allow_wildcard"]; !absent(raw) {
			var b bool
			if err := json.Unmarshal(raw, &b); err != nil {
				return in, badRequest("options.allow_wildcard must be a boolean.")
			}
			in.AllowWildcard = b
		}
	}
	return in, nil
}

// one answers e alone, as one decision.
func (h *Handler) one(c fiber.Ctx, e evaluationIn) error {
	ev, err := e.complete("")
	if err != nil {
		return err
	}
	decisions, err := h.evaluate(c, []Evaluation{ev}, ExecuteAll)
	if err != nil {
		return err
	}
	return c.JSON(decisionResponse{Decision: decisions[0]})
}

// evaluate decides evals and returns, and counts, the decisions answered
// under semantic. A batch that stops early is decided whole, in one read, and
// answers only up to where it stops.
func (h *Handler) evaluate(c fiber.Ctx, evals []Evaluation, semantic string) ([]bool, error) {
	decisions, err := h.store.Evaluate(c.Context(), h.src.Current(), evals)
	if err != nil {
		return nil, httpx.MapDB(c.Context(), err, "failed to evaluate access", httpx.DBErr{})
	}
	decisions = answered(decisions, semantic)
	metrics.RecordEvaluations(decisions)
	return decisions, nil
}

// answered is the decisions a batch answers under semantic.
func answered(decisions []bool, semantic string) []bool {
	for i, d := range decisions {
		if (semantic == DenyOnFirstDeny && !d) || (semantic == PermitOnFirstPermit && d) {
			return decisions[:i+1]
		}
	}
	return decisions
}

// echoRequestID returns the caller's X-Request-ID, as AuthZEN asks
// (section 10.1.3), errors included.
func echoRequestID(c fiber.Ctx) {
	if rid := c.Get("X-Request-ID"); rid != "" {
		c.Set("X-Request-ID", rid)
	}
}

// evaluationIn is one evaluation as read: each part nil when it's absent.
// context and properties are read past: accepted and ignored.
type evaluationIn struct {
	subject  *subjectIn
	resource *resourceIn
	action   *string // the permission
}

type subjectIn struct {
	typ, id string
}

type resourceIn struct {
	typ, id string
}

// or fills e's missing parts from defaults. A part present replaces the
// default whole.
func (e evaluationIn) or(defaults evaluationIn) evaluationIn {
	if e.subject == nil {
		e.subject = defaults.subject
	}
	if e.resource == nil {
		e.resource = defaults.resource
	}
	if e.action == nil {
		e.action = defaults.action
	}
	return e
}

// complete is e as an Evaluation, or a 400 naming the part it lacks. path is
// where the item sits, "" for the top level.
func (e evaluationIn) complete(path string) (Evaluation, error) {
	for _, missing := range []struct {
		name string
		gone bool
	}{{"subject", e.subject == nil}, {"resource", e.resource == nil}, {"action", e.action == nil}} {
		if !missing.gone {
			continue
		}
		if path == "" {
			return Evaluation{}, badRequest("%s is required.", missing.name)
		}
		return Evaluation{}, badRequest("%s needs a %s, in the item or at the top level.", path, missing.name)
	}
	prefix := ""
	if path != "" {
		prefix = path + "."
	}
	if e.subject.typ == SubjectTypeMember && !id.Valid(e.resource.id) {
		return Evaluation{}, badRequest("%sresource.id must be a node id.", prefix)
	}
	return Evaluation{
		SubjectType:  e.subject.typ,
		SubjectID:    e.subject.id,
		ResourceType: e.resource.typ,
		ResourceID:   e.resource.id,
		Permission:   *e.action,
	}, nil
}

// isValidResourceSegment validates visible ASCII without '/' within maxLen.
func isValidResourceSegment(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x21 || b > 0x7e || b == '/' {
			return false
		}
	}
	return true
}

// readEvaluation reads subject, resource and action from an object, each
// where present. prefix is the object's path with a trailing dot, "" at the
// top level.
func readEvaluation(obj map[string]json.RawMessage, prefix string) (evaluationIn, error) {
	var e evaluationIn
	if s, err := objectAt(obj["subject"], prefix+"subject"); err != nil {
		return e, err
	} else if s != nil {
		typ, err := stringAt(s, prefix+"subject.type")
		if err != nil {
			return e, err
		}
		var what string
		switch typ {
		case SubjectTypeMember:
			what = "a member id"
		case SubjectTypeUser:
			what = "a user id"
		default:
			return e, badRequest("%ssubject.type must be \"member\" or \"user\".", prefix)
		}
		subjectID, err := idAt(s, prefix+"subject.id", what)
		if err != nil {
			return e, err
		}
		e.subject = &subjectIn{typ: typ, id: subjectID}
	}
	if r, err := objectAt(obj["resource"], prefix+"resource"); err != nil {
		return e, err
	} else if r != nil {
		resType, err := stringAt(r, prefix+"resource.type")
		if err != nil {
			return e, err
		}
		if !isValidResourceSegment(resType, 64) {
			return e, badRequest("%sresource.type must be a valid resource type.", prefix)
		}
		resID, err := stringAt(r, prefix+"resource.id")
		if err != nil {
			return e, err
		}
		if !isValidResourceSegment(resID, 256) {
			return e, badRequest("%sresource.id must be a valid resource id.", prefix)
		}
		e.resource = &resourceIn{typ: resType, id: resID}
	}
	if a, err := objectAt(obj["action"], prefix+"action"); err != nil {
		return e, err
	} else if a != nil {
		name, err := stringAt(a, prefix+"action.name")
		if err != nil {
			return e, err
		}
		if name == "" {
			return e, badRequest("%saction.name must be a permission.", prefix)
		}
		e.action = &name
	}
	return e, nil
}

// readSemantic is options.evaluations_semantic, execute_all when absent.
// Other options are ignored.
func readSemantic(raw json.RawMessage) (string, error) {
	opts, err := objectAt(raw, "options")
	if err != nil || opts == nil {
		return ExecuteAll, err
	}
	semantic, err := stringAt(opts, "options.evaluations_semantic")
	if err != nil {
		return "", err
	}
	switch semantic {
	case "":
		return ExecuteAll, nil
	case ExecuteAll, DenyOnFirstDeny, PermitOnFirstPermit:
		return semantic, nil
	}
	return "", badRequest("options.evaluations_semantic must be %s, %s or %s.", ExecuteAll, DenyOnFirstDeny, PermitOnFirstPermit)
}

// readItems is the evaluations array, at most MaxEvaluations items.
func readItems(raw json.RawMessage) ([]json.RawMessage, error) {
	if absent(raw) {
		return nil, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, badRequest("evaluations must be an array.")
	}
	if len(items) > MaxEvaluations {
		return nil, badRequest("evaluations holds at most %d items.", MaxEvaluations)
	}
	return items, nil
}

// readBody reads the request body as a JSON object. A body not sent as
// application/json isn't one.
func readBody(c fiber.Ctx) (map[string]json.RawMessage, error) {
	if !httpx.IsJSON(c) {
		return nil, badRequest("The body must be a JSON object.")
	}
	return readObject(c.Body())
}

func readObject(body []byte) (map[string]json.RawMessage, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return nil, badRequest("The body must be a JSON object.")
	}
	return obj, nil
}

// objectAt reads raw as an object: nil when it's absent or null.
func objectAt(raw json.RawMessage, path string) (map[string]json.RawMessage, error) {
	if absent(raw) {
		return nil, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, badRequest("%s must be an object.", path)
	}
	return obj, nil
}

// stringAt reads the last key of path from obj as a string: "" when absent
// or null.
func stringAt(obj map[string]json.RawMessage, path string) (string, error) {
	raw := obj[lastKey(path)]
	if absent(raw) {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", badRequest("%s must be a string.", path)
	}
	return s, nil
}

// idAt reads an id: a lowercase ULID, what the API calls what.
func idAt(obj map[string]json.RawMessage, path, what string) (string, error) {
	v, err := stringAt(obj, path)
	if err != nil {
		return "", err
	}
	if !id.Valid(v) {
		return "", badRequest("%s must be %s.", path, what)
	}
	return v, nil
}

func lastKey(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '.' {
			return path[i+1:]
		}
	}
	return path
}

// absent is a key not sent, or sent as null.
func absent(raw json.RawMessage) bool {
	return len(raw) == 0 || string(raw) == "null"
}

func badRequest(format string, args ...any) error {
	return errors.InvalidRequestMessage(fmt.Sprintf(format, args...))
}
