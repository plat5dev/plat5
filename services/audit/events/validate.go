package events

import (
	"bytes"
	"encoding/json"
	stderrors "errors"
	"math"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/plat5dev/plat5/audit/errors"
)

// The gateway decides an event's fields; audit stores what it's sent
// (docs/reference/api/internal.md#audit). A body is refused only for what
// can't be stored: a missing occurred_at or service, or a value of the wrong
// type. Unknown fields are ignored.

type intentRequest struct {
	OccurredAt *string           `json:"occurred_at"`
	Action     *string           `json:"action"`
	Nodes      []Node            `json:"nodes"`
	Actor      Actor             `json:"actor"`
	Service    *string           `json:"service"`
	Method     *string           `json:"method"`
	Route      *string           `json:"route"`
	Params     map[string]string `json:"params"`
	IP         *string           `json:"ip"`
	UserAgent  *string           `json:"user_agent"`
	// A gateway refusal or async-mode completed event: the intent arrives final.
	Outcome       *string         `json:"outcome"`
	Status        *int            `json:"status"`
	Details       json.RawMessage `json:"details"`
	CreatedID     *string         `json:"created_id"`
	NamedNodeIDs  []string        `json:"named_node_ids"`
	NamedMemberID *string         `json:"named_member_id"`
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

// decode unmarshals body into dst. A type error names its field.
func decode(body []byte, dst any) error {
	if err := json.Unmarshal(body, dst); err != nil {
		var typeErr *json.UnmarshalTypeError
		if stderrors.As(err, &typeErr) && typeErr.Field != "" {
			return errors.FieldError(typeErr.Field, "")
		}
		return errors.FieldError("body", "")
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
		return errors.FieldError("actor.type", "")
	}
	return nil
}

// ParseIntent reads a gateway intent body for requestID. A refusal's intent
// carries its outcome, returned as final; otherwise the outcome is nil.
func ParseIntent(requestID string, body []byte) (*Intent, *Outcome, error) {
	if requestID == "" {
		return nil, nil, errors.FieldError("request_id", "")
	}
	var req intentRequest
	if err := decode(body, &req); err != nil {
		return nil, nil, err
	}
	if req.OccurredAt == nil {
		return nil, nil, errors.FieldError("occurred_at", "")
	}
	at, err := parseOccurredAt(*req.OccurredAt)
	if err != nil {
		return nil, nil, err
	}
	if req.Service == nil || *req.Service == "" {
		return nil, nil, errors.FieldError("service", "")
	}
	if !validStatus(req.Status) {
		return nil, nil, errors.FieldError("status", "")
	}
	if req.Outcome != nil && *req.Outcome == "" {
		return nil, nil, errors.FieldError("outcome", "")
	}
	if err := normalizeGatewayActorType(&req.Actor); err != nil {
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
		return nil, nil, errors.FieldError("idempotency_key", "")
	}
	if req.OccurredAt == nil {
		return nil, nil, errors.FieldError("occurred_at", "")
	}
	at, err := parseOccurredAt(*req.OccurredAt)
	if err != nil {
		return nil, nil, err
	}
	if req.Service == nil || *req.Service == "" {
		return nil, nil, errors.FieldError("service", "")
	}
	if req.Action == nil || *req.Action == "" || len(*req.Action) > 128 || !visibleASCII(*req.Action) {
		return nil, nil, errors.FieldError("action", "")
	}
	if !validActorType(req.Actor.Type) {
		return nil, nil, errors.FieldError("actor.type", "")
	}
	if req.RequestID != nil && *req.RequestID == "" {
		return nil, nil, errors.FieldError("request_id", "")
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
		return nil, errors.FieldError("request_id", "")
	}
	var req outcomeRequest
	if err := decode(body, &req); err != nil {
		return nil, err
	}
	if req.Outcome == nil || *req.Outcome == "" || *req.Outcome == OutcomePending {
		return nil, errors.FieldError("outcome", "")
	}
	if !validStatus(req.Status) {
		return nil, errors.FieldError("status", "")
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
		return time.Time{}, errors.FieldError("occurred_at", "")
	}
	ms := at.UnixMilli()
	if ms < 0 || uint64(ms) > ulid.MaxTime() {
		return time.Time{}, errors.FieldError("occurred_at", "")
	}
	// The event is to the millisecond, and so is its id.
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
			return nil, errors.FieldError("details", "")
		}
		out.Details = json.RawMessage(details)
	}
	return out, nil
}

func validStatus(s *int) bool {
	return s == nil || (*s >= math.MinInt32 && *s <= math.MaxInt32)
}
