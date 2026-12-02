package events

import (
	"encoding/json"
	"time"
)

// Event origin (Contract 7: two-tier audit).
const (
	SourceGateway = "gateway"
	SourceService = "service"
)

// Outcomes (docs/reference/api/audit.md#event). Pending is the one a gateway
// intent writes; a rejected intent or service outbox event arrives final.
const (
	OutcomePending    = "pending"
	OutcomeRejected   = "rejected"
	OutcomeResponded  = "responded"
	OutcomeNoResponse = "no_response"
	OutcomeRecorded   = "recorded"
)

// Credential type used on an audited request.
const (
	AuthJWT               = "jwt"
	AuthUserKey           = "user_key"
	AuthMemberKey         = "member_key"
	AuthServiceAccountKey = "service_account_key"
)

// Discriminated actor types (Contract 7).
const (
	ActorMember  = "member"
	ActorUser    = "user"
	ActorSystem  = "system"
	ActorSupport = "support"
)

// Actor identifies who performed the audited action. On a kind route Type is
// "member" and MemberID is set; on a user route Type is "user" and UserID is
// set; service outbox events may also record "system" or "support" actors with
// an optional opaque Ref (worker name, job id, sanitized ticket reference).
type Actor struct {
	Type     string  `json:"type"`
	MemberID *string `json:"member_id"`
	UserID   *string `json:"user_id"`
	AuthType *string `json:"auth_type"`
	KeyID    *string `json:"key_id"`
	Ref      *string `json:"ref"`
}

// Node is one node of the chain a route addressed.
type Node struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// Intent is the immutable core of an audit event (what the gateway knew before
// forwarding, or the event metadata submitted by a service outbox).
// RootID is Nodes[0].ID, nil on a user route or a nodeless service event.
type Intent struct {
	Source         string
	RequestID      *string
	IdempotencyKey *string
	Action         *string
	OccurredAt     time.Time
	RootID         *string
	Nodes          []Node
	Actor          Actor
	Service        string
	Method         *string
	Route          *string
	Params         map[string]string
	IP             *string
	UserAgent      *string
}

// Outcome is how the request ended. Status is nil when the client was gone
// before an answer or for service outbox events (outcome = "recorded").
// Details is nil for null.
//
// CreatedID is the id a create produced. NamedNodeIDs and NamedMemberID are the
// chain a user route changed and the member in it: they add the event to
// each named node's log.
type Outcome struct {
	// EventOccurredAt is an optional hint matching the intent's occurred_at,
	// used to prune ApplyOutcome to a single monthly partition.
	EventOccurredAt *time.Time
	Outcome         string
	Status          *int
	Details         json.RawMessage
	CreatedID       *string
	NamedNodeIDs    []string
	NamedMemberID   *string
}

type Event struct {
	ID           string
	FinalizedSeq *int64
	Intent
	Outcome
}

// Filter is one log's list query. Log is the log's key: a node id, or
// UserLog(user id). NodeRead is a node's log, where a user route's event
// shows its named member as the actor and no user id. Empty strings and nil
// pointers do not filter.
type Filter struct {
	Log            string
	NodeRead       bool
	Limit          int
	StartingAfter  string
	Source         string
	Action         string
	ActorMemberID  string
	Service        string
	Method         string
	Route          string
	Outcome        string
	Status         *int
	RequestID      string
	CreatedID      string
	Params         map[string]string
	OccurredAfter  *time.Time
	OccurredBefore *time.Time
}

// UserLog is the log key of a person's own log.
func UserLog(userID string) string {
	return "user:" + userID
}
