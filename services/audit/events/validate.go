package events

import (
	"bytes"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"math"
	"strings"
	"time"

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
	NamedNodeIDs  []string          `json:"named_node_ids"`
	NamedMemberID *string           `json:"named_member_id"`
}

type serviceEventRequest struct {
	IdempotencyKey *string           `json:"idempotency_key"`
	OccurredAt     *string           `json:"occurred_at"`
	RequestID      *string           `json:"request_id"`
	Service        *string           `json:"service"`
	Action         *string           `json:"action"`
	Nodes          []Node            `json:"nodes"`
	Actor          Actor             `json:"actor"`
	Method         *string           `json:"method"`
	Route          *string           `json:"route"`
	Params         map[string]string `json:"params"`
	IP             *string           `json:"ip"`
	UserAgent      *string           `json:"user_agent"`
	Details        json.RawMessage   `json:"details"`
	CreatedID      *string           `json:"created_id"`
	NamedNodeIDs   []string          `json:"named_node_ids"`
	NamedMemberID  *string           `json:"named_member_id"`
}

type outcomeRequest struct {
	OccurredAt    *string         `json:"occurred_at"`
	Outcome       *string         `json:"outcome"`
	Status        *int            `json:"status"`
	Details       json.RawMessage `json:"details"`
	CreatedID     *string         `json:"created_id"`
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

func validateNodes(nodes []Node) error {
	for i, n := range nodes {
		if strings.TrimSpace(n.Kind) == "" || len(n.Kind) > maxNodeFieldLen || strings.ContainsRune(n.Kind, 0) {
			return apierr.FieldError(fmt.Sprintf("nodes[%d].kind", i), "node kind must be a non-empty string")
		}
		if strings.TrimSpace(n.ID) == "" || len(n.ID) > maxNodeFieldLen || strings.ContainsRune(n.ID, 0) {
			return apierr.FieldError(fmt.Sprintf("nodes[%d].id", i), "node id must be a non-empty string")
		}
	}
	return nil
}

// ParseIntent reads a gateway intent body for requestID.
func ParseIntent(requestID string, body []byte) (*Intent, *Outcome, error) {
	if requestID == "" {
		return nil, nil, apierr.FieldError("request_id", "request_id is required")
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
		return nil, nil, apierr.FieldError("status", "status must be a 32-bit integer")
	}
	if req.Outcome != nil && *req.Outcome == "" {
		return nil, nil, apierr.FieldError("outcome", "outcome must not be empty")
	}
	if err := normalizeGatewayActorType(&req.Actor); err != nil {
		return nil, nil, err
	}
	if err := validateNodes(req.Nodes); err != nil {
		return nil, nil, err
	}

	reqID := requestID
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
	final, err := parseOutcomeFields(*req.Outcome, req.Status, req.Details, req.CreatedID, req.NamedNodeIDs, req.NamedMemberID, nil)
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
	if !validActorType(req.Actor.Type) {
		return nil, nil, apierr.FieldError("actor.type", "actor.type must be one of member, user, system, or support")
	}
	if req.RequestID != nil && *req.RequestID == "" {
		return nil, nil, apierr.FieldError("request_id", "request_id must not be empty when provided")
	}
	if err := validateNodes(req.Nodes); err != nil {
		return nil, nil, err
	}

	out, err := parseOutcomeFields(OutcomeRecorded, nil, req.Details, req.CreatedID, req.NamedNodeIDs, req.NamedMemberID, nil)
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
	if requestID == "" {
		return nil, apierr.FieldError("request_id", "request_id is required")
	}
	var req outcomeRequest
	if err := decode(body, &req); err != nil {
		return nil, err
	}
	if req.Outcome == nil || *req.Outcome == "" || *req.Outcome == OutcomePending {
		return nil, apierr.FieldError("outcome", "outcome is required and cannot be pending")
	}
	if !validStatus(req.Status) {
		return nil, apierr.FieldError("status", "status must be a 32-bit integer")
	}
	var occurredAt *time.Time
	if req.OccurredAt != nil {
		at, err := parseOccurredAt(*req.OccurredAt)
		if err != nil {
			return nil, err
		}
		occurredAt = &at
	}
	return parseOutcomeFields(*req.Outcome, req.Status, req.Details, req.CreatedID, req.NamedNodeIDs, req.NamedMemberID, occurredAt)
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

func parseOutcomeFields(outcome string, status *int, detailsRaw json.RawMessage, createdID *string, namedNodeIDs []string, namedMemberID *string, occurredAt *time.Time) (*Outcome, error) {
	out := &Outcome{
		EventOccurredAt: occurredAt,
		Outcome:         outcome,
		Status:          status,
		CreatedID:       createdID,
		NamedNodeIDs:    namedNodeIDs,
		NamedMemberID:   namedMemberID,
	}
	if out.NamedNodeIDs == nil {
		out.NamedNodeIDs = []string{}
	}
	details := bytes.TrimSpace(detailsRaw)
	if len(details) > 0 && !bytes.Equal(details, []byte("null")) {
		if details[0] != '{' {
			return nil, apierr.FieldError("details", "details must be a JSON object or null")
		}
		out.Details = json.RawMessage(details)
	}
	return out, nil
}

func validStatus(s *int) bool {
	return s == nil || (*s >= math.MinInt32 && *s <= math.MaxInt32)
}
