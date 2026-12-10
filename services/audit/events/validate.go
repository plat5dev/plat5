package events

import (
	"bytes"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/oklog/ulid/v2"

	"github.com/plat5dev/plat5/internal/svc/apierr"
)

const (
	maxOccurredPast   = 10 * 365 * 24 * time.Hour
	maxOccurredFuture = 365 * 24 * time.Hour
	maxNodeFieldLen   = 256
)

type intentRequest struct {
	OccurredAt    *string           `json:"occurred_at"`
	Action        *string           `json:"action"`
	Nodes         []Node            `json:"nodes"`
	Actor         Actor             `json:"actor"`
	Service       *string           `json:"service"`
	Method        *string           `json:"method"`
	Route         *string           `json:"route"`
	Params        map[string]string `json:"params"`
	IP            *string           `json:"ip"`
	UserAgent     *string           `json:"user_agent"`
	Outcome       *string           `json:"outcome"`
	Status        *int              `json:"status"`
	Details       json.RawMessage   `json:"details"`
	CreatedID     *string           `json:"created_id"`
	Resource      *string           `json:"resource"`
	NamedNodeIDs  []string          `json:"named_node_ids"`
	NamedMemberID *string           `json:"named_member_id"`
}

type serviceEventRequest struct {
	IdempotencyKey *string           `json:"idempotency_key"`
	OccurredAt     *string           `json:"occurred_at"`
	RequestID      *string           `json:"request_id"`
	Service        *string           `json:"service"`
	Action         *string           `json:"action"`
	Outcome        *string           `json:"outcome"`
	Nodes          []Node            `json:"nodes"`
	Actor          Actor             `json:"actor"`
	Method         *string           `json:"method"`
	Route          *string           `json:"route"`
	Params         map[string]string `json:"params"`
	IP             *string           `json:"ip"`
	UserAgent      *string           `json:"user_agent"`
	Details        json.RawMessage   `json:"details"`
	CreatedID      *string           `json:"created_id"`
	Resource       *string           `json:"resource"`
	NamedNodeIDs   []string          `json:"named_node_ids"`
	NamedMemberID  *string           `json:"named_member_id"`
}

type outcomeRequest struct {
	OccurredAt    *string         `json:"occurred_at"`
	Outcome       *string         `json:"outcome"`
	Status        *int            `json:"status"`
	Details       json.RawMessage `json:"details"`
	CreatedID     *string         `json:"created_id"`
	Resource      *string         `json:"resource"`
	NamedNodeIDs  []string        `json:"named_node_ids"`
	NamedMemberID *string         `json:"named_member_id"`
}

func decode(body []byte, dst any) error {
	if err := json.Unmarshal(body, dst); err != nil {
		var typeErr *json.UnmarshalTypeError
		if stderrors.As(err, &typeErr) && typeErr.Field != "" {
			return apierr.FieldError(typeErr.Field, fmt.Sprintf("invalid type for %s", typeErr.Field))
		}
		return apierr.FieldError("body", "request body must be a valid JSON object")
	}
	return nil
}

func validActorType(t string) bool {
	switch t {
	case ActorMember, ActorUser, ActorSystem, ActorSupport:
		return true
	default:
		return false
	}
}

func validOutcome(v string) bool {
	switch v {
	case OutcomePending, OutcomeRejected, OutcomeResponded, OutcomeNoResponse, OutcomeRecorded:
		return true
	default:
		return false
	}
}

func validFinalOutcome(v string) bool {
	switch v {
	case OutcomeRejected, OutcomeResponded, OutcomeNoResponse, OutcomeRecorded:
		return true
	default:
		return false
	}
}

func hasNUL(s string) bool {
	return strings.IndexByte(s, 0) >= 0
}

func checkNoNULPtr(path string, v *string) error {
	if v != nil && hasNUL(*v) {
		return apierr.FieldError(path, path+" must not contain NUL bytes")
	}
	return nil
}

func checkActorText(a Actor) error {
	for _, f := range []struct {
		path string
		val  *string
	}{
		{"actor.member_id", a.MemberID},
		{"actor.user_id", a.UserID},
		{"actor.auth_type", a.AuthType},
		{"actor.key_id", a.KeyID},
		{"actor.ref", a.Ref},
	} {
		if err := checkNoNULPtr(f.path, f.val); err != nil {
			return err
		}
	}
	if a.UserID != nil && strings.ContainsRune(*a.UserID, ':') {
		return apierr.FieldError("actor.user_id", "actor.user_id must not contain ':'")
	}
	return nil
}

func checkParamsText(params map[string]string) error {
	for k, v := range params {
		if hasNUL(k) || hasNUL(v) {
			return apierr.FieldError("params", "params keys and values must not contain NUL bytes")
		}
	}
	return nil
}

func checkIntentTextFields(reqID *string, service string, action, method, route, ip, userAgent *string, actor Actor, params map[string]string) error {
	if err := checkNoNULPtr("request_id", reqID); err != nil {
		return err
	}
	if hasNUL(service) {
		return apierr.FieldError("service", "service must not contain NUL bytes")
	}
	for _, f := range []struct {
		path string
		val  *string
	}{
		{"action", action},
		{"method", method},
		{"route", route},
		{"ip", ip},
		{"user_agent", userAgent},
	} {
		if err := checkNoNULPtr(f.path, f.val); err != nil {
			return err
		}
	}
	if err := checkActorText(actor); err != nil {
		return err
	}
	return checkParamsText(params)
}

func jsonContainsNUL(root any) bool {
	stack := []any{root}
	for len(stack) > 0 {
		v := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch t := v.(type) {
		case string:
			if hasNUL(t) {
				return true
			}
		case map[string]any:
			for k, val := range t {
				if hasNUL(k) {
					return true
				}
				stack = append(stack, val)
			}
		case []any:
			stack = append(stack, t...)
		}
	}
	return false
}

func normalizeGatewayActorType(a *Actor) error {
	if a.Type == "" {
		switch {
		case a.MemberID != nil:
			a.Type = ActorMember
		case a.UserID != nil:
			a.Type = ActorUser
		default:
			a.Type = ActorSystem
		}
		return nil
	}
	if !validActorType(a.Type) {
		return apierr.FieldError("actor.type", "actor.type must be one of member, user, system, or support")
	}
	return nil
}

func validResourceType(s string) bool {
	return len(s) >= 1 && len(s) <= 64 && visibleASCII(s) && !strings.ContainsAny(s, "/:")
}

func validResourceID(s string) bool {
	return len(s) >= 1 && len(s) <= 256 && visibleASCII(s) && !strings.ContainsRune(s, '/')
}

func validateResource(path string, v *string) error {
	if v == nil {
		return nil
	}
	s := *v
	typ, resID, ok := strings.Cut(s, ":")
	if !ok || !validResourceType(typ) || !validResourceID(resID) {
		return apierr.FieldError(path, path+" must be '<type>:<id>' using printable non-whitespace ASCII without '/' (type 1-64 chars without ':', id 1-256 chars)")
	}
	return nil
}

func validateNodes(nodes []Node) error {
	for i, n := range nodes {
		if strings.TrimSpace(n.Kind) == "" || len(n.Kind) > maxNodeFieldLen || strings.ContainsRune(n.Kind, 0) {
			return apierr.FieldError(fmt.Sprintf("nodes[%d].kind", i), "node kind must be a non-empty string")
		}
		if strings.TrimSpace(n.ID) == "" || len(n.ID) > maxNodeFieldLen || strings.ContainsRune(n.ID, 0) || strings.ContainsRune(n.ID, ':') {
			return apierr.FieldError(fmt.Sprintf("nodes[%d].id", i), "node id must be a non-empty string without ':'")
		}
	}
	return nil
}

// ParseIntent reads a gateway intent body for requestID.
func ParseIntent(requestID string, body []byte) (*Intent, *Outcome, error) {
	if requestID == "" || hasNUL(requestID) {
		return nil, nil, apierr.FieldError("request_id", "request_id is required and must not contain NUL bytes")
	}
	var req intentRequest
	if err := decode(body, &req); err != nil {
		return nil, nil, err
	}
	if req.OccurredAt == nil {
		return nil, nil, apierr.FieldError("occurred_at", "occurred_at is required (RFC3339 timestamp)")
	}
	at, err := parseOccurredAt(*req.OccurredAt)
	if err != nil {
		return nil, nil, err
	}
	if req.Service == nil || *req.Service == "" {
		return nil, nil, apierr.FieldError("service", "service is required")
	}
	if !validStatus(req.Status) {
		return nil, nil, apierr.FieldError("status", "status must be an HTTP status code between 100 and 599")
	}
	if req.Outcome != nil && !validOutcome(*req.Outcome) {
		return nil, nil, apierr.FieldError("outcome", "outcome must be one of pending, rejected, responded, no_response, or recorded")
	}
	if err := normalizeGatewayActorType(&req.Actor); err != nil {
		return nil, nil, err
	}
	if err := validateNodes(req.Nodes); err != nil {
		return nil, nil, err
	}
	reqID := requestID
	if err := checkIntentTextFields(&reqID, *req.Service, req.Action, req.Method, req.Route, req.IP, req.UserAgent, req.Actor, req.Params); err != nil {
		return nil, nil, err
	}
	if err := validateResource("resource", req.Resource); err != nil {
		return nil, nil, err
	}

	in := &Intent{
		Source:     SourceGateway,
		RequestID:  &reqID,
		Action:     req.Action,
		OccurredAt: at,
		Nodes:      req.Nodes,
		Actor:      req.Actor,
		Service:    *req.Service,
		Method:     req.Method,
		Route:      req.Route,
		Params:     req.Params,
		IP:         req.IP,
		UserAgent:  req.UserAgent,
		Resource:   req.Resource,
	}
	if in.Nodes == nil {
		in.Nodes = []Node{}
	}
	if in.Params == nil {
		in.Params = map[string]string{}
	}
	if len(in.Nodes) > 0 {
		root := in.Nodes[0].ID
		in.RootID = &root
	}

	if req.Outcome == nil || *req.Outcome == OutcomePending {
		return in, nil, nil
	}
	final, err := parseOutcomeFields(*req.Outcome, req.Status, req.Details, req.CreatedID, req.Resource, req.NamedNodeIDs, req.NamedMemberID, nil)
	if err != nil {
		return nil, nil, err
	}
	return in, final, nil
}

// ParseServiceEvent reads a POST /internal/events body for an opt-in
// transactional outbox or background-job audit event (Contract 7).
func ParseServiceEvent(body []byte) (*Intent, *Outcome, error) {
	var req serviceEventRequest
	if err := decode(body, &req); err != nil {
		return nil, nil, err
	}
	if req.IdempotencyKey == nil || *req.IdempotencyKey == "" || len(*req.IdempotencyKey) > 256 || !visibleASCII(*req.IdempotencyKey) {
		return nil, nil, apierr.FieldError("idempotency_key", "idempotency_key is required (1-256 visible ASCII chars)")
	}
	if req.OccurredAt == nil {
		return nil, nil, apierr.FieldError("occurred_at", "occurred_at is required (RFC3339 timestamp)")
	}
	at, err := parseOccurredAt(*req.OccurredAt)
	if err != nil {
		return nil, nil, err
	}
	if req.Service == nil || *req.Service == "" {
		return nil, nil, apierr.FieldError("service", "service is required")
	}
	if req.Action == nil || *req.Action == "" || len(*req.Action) > 128 || !visibleASCII(*req.Action) {
		return nil, nil, apierr.FieldError("action", "action is required (1-128 visible ASCII chars)")
	}
	if req.Outcome != nil && *req.Outcome != OutcomeRecorded {
		return nil, nil, apierr.FieldError("outcome", "service event outcome must be recorded")
	}
	if !validActorType(req.Actor.Type) {
		return nil, nil, apierr.FieldError("actor.type", "actor.type must be one of member, user, system, or support")
	}
	if req.RequestID != nil && *req.RequestID == "" {
		return nil, nil, apierr.FieldError("request_id", "request_id must not be empty when provided")
	}
	if err := validateNodes(req.Nodes); err != nil {
		return nil, nil, err
	}
	if err := checkIntentTextFields(req.RequestID, *req.Service, req.Action, req.Method, req.Route, req.IP, req.UserAgent, req.Actor, req.Params); err != nil {
		return nil, nil, err
	}
	if err := validateResource("resource", req.Resource); err != nil {
		return nil, nil, err
	}

	out, err := parseOutcomeFields(OutcomeRecorded, nil, req.Details, req.CreatedID, req.Resource, req.NamedNodeIDs, req.NamedMemberID, nil)
	if err != nil {
		return nil, nil, err
	}

	in := &Intent{
		Source:         SourceService,
		RequestID:      req.RequestID,
		IdempotencyKey: req.IdempotencyKey,
		Action:         req.Action,
		OccurredAt:     at,
		Nodes:          req.Nodes,
		Actor:          req.Actor,
		Service:        *req.Service,
		Method:         req.Method,
		Route:          req.Route,
		Params:         req.Params,
		IP:             req.IP,
		UserAgent:      req.UserAgent,
		Resource:       req.Resource,
	}
	if in.Nodes == nil {
		in.Nodes = []Node{}
	}
	if in.Params == nil {
		in.Params = map[string]string{}
	}
	if len(in.Nodes) > 0 {
		root := in.Nodes[0].ID
		in.RootID = &root
	}
	return in, out, nil
}

// ParseOutcome reads an outcome body. Pending is not an outcome.
func ParseOutcome(requestID string, body []byte) (*Outcome, error) {
	if requestID == "" || hasNUL(requestID) {
		return nil, apierr.FieldError("request_id", "request_id is required and must not contain NUL bytes")
	}
	var req outcomeRequest
	if err := decode(body, &req); err != nil {
		return nil, err
	}
	if req.Outcome == nil || !validFinalOutcome(*req.Outcome) {
		return nil, apierr.FieldError("outcome", "outcome must be one of rejected, responded, no_response, or recorded")
	}
	if !validStatus(req.Status) {
		return nil, apierr.FieldError("status", "status must be an HTTP status code between 100 and 599")
	}
	var occurredAt *time.Time
	if req.OccurredAt != nil {
		at, err := parseOccurredAt(*req.OccurredAt)
		if err != nil {
			return nil, err
		}
		occurredAt = &at
	}
	return parseOutcomeFields(*req.Outcome, req.Status, req.Details, req.CreatedID, req.Resource, req.NamedNodeIDs, req.NamedMemberID, occurredAt)
}

func parseOccurredAt(raw string) (time.Time, error) {
	at, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, apierr.FieldError("occurred_at", "occurred_at must be a valid RFC3339 timestamp")
	}
	ms := at.UnixMilli()
	if ms < 0 || uint64(ms) > ulid.MaxTime() {
		return time.Time{}, apierr.FieldError("occurred_at", "occurred_at is outside valid timestamp range")
	}
	now := time.Now().UTC()
	if at.Before(now.Add(-maxOccurredPast)) || at.After(now.Add(maxOccurredFuture)) {
		return time.Time{}, apierr.FieldError("occurred_at", "occurred_at must be within 10 years in the past and 1 year in the future")
	}
	return at.UTC().Truncate(time.Millisecond), nil
}

func parseOutcomeFields(outcome string, status *int, detailsRaw json.RawMessage, createdID *string, resource *string, namedNodeIDs []string, namedMemberID *string, occurredAt *time.Time) (*Outcome, error) {
	if err := checkNoNULPtr("created_id", createdID); err != nil {
		return nil, err
	}
	if err := validateResource("resource", resource); err != nil {
		return nil, err
	}
	if err := checkNoNULPtr("named_member_id", namedMemberID); err != nil {
		return nil, err
	}
	out := &Outcome{
		EventOccurredAt: occurredAt,
		Outcome:         outcome,
		Status:          status,
		CreatedID:       createdID,
		NamedResource:   resource,
		NamedNodeIDs:    namedNodeIDs,
		NamedMemberID:   namedMemberID,
	}
	if out.NamedNodeIDs == nil {
		out.NamedNodeIDs = []string{}
	}
	for i, nid := range out.NamedNodeIDs {
		if strings.TrimSpace(nid) == "" || len(nid) > maxNodeFieldLen || strings.ContainsRune(nid, 0) || strings.ContainsRune(nid, ':') {
			return nil, apierr.FieldError(fmt.Sprintf("named_node_ids[%d]", i), "named node id must be a non-empty string without ':'")
		}
	}
	details := bytes.TrimSpace(detailsRaw)
	if len(details) > 0 && !bytes.Equal(details, []byte("null")) {
		if details[0] != '{' {
			return nil, apierr.FieldError("details", "details must be a JSON object or null")
		}
		if bytes.IndexByte(details, 0) >= 0 || !utf8.Valid(details) {
			return nil, apierr.FieldError("details", "details must be valid UTF-8 without NUL bytes")
		}
		var parsed any
		if err := json.Unmarshal(details, &parsed); err != nil {
			return nil, apierr.FieldError("details", "details must be a valid JSON object")
		}
		if jsonContainsNUL(parsed) {
			return nil, apierr.FieldError("details", "details must not contain NUL bytes")
		}
		out.Details = json.RawMessage(details)
	}
	return out, nil
}

func validStatus(s *int) bool {
	return s == nil || (*s >= 100 && *s <= 599)
}
