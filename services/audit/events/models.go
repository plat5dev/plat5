package events

import (
	"encoding/json"
	"time"

	"github.com/plat5dev/plat5/internal/svc/feedhead"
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

// Actor identifies who performed the audited action.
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

// Intent is the immutable core of an audit event.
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
	Resource       *string
}

// Outcome is how the request ended.
type Outcome struct {
	EventOccurredAt *time.Time
	Outcome         string
	Status          *int
	Details         json.RawMessage
	CreatedID       *string
	NamedResource   *string
	NamedNodeIDs    []string
	NamedMemberID   *string
}

type Event struct {
	ID           string
	ExportCursor feedhead.Cursor
	Intent
	Outcome
}

// ExportStatus captures the current visible export head and pruning watermark.
type ExportStatus struct {
	Head          feedhead.Cursor
	PrunedCursor  feedhead.Cursor
	PrunedThrough *time.Time
}

// ExportPageResult carries the export status and event page read atomically
// inside one REPEATABLE READ READ ONLY transaction so concurrent audit prune
// cannot slip between the watermark check and the event query.
type ExportPageResult struct {
	Status  ExportStatus
	Events  []*Event
	HasMore bool
}

// Filter is one log's list query.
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
	Resource       string
	Params         map[string]string
	OccurredAfter  *time.Time
	OccurredBefore *time.Time
}

// NodeLogKey is the namespaced audit_log_keys key for a node's log.
func NodeLogKey(nodeID string) string {
	return "node:" + nodeID
}

// UserLogKey is the namespaced audit_log_keys key for a person's own log.
func UserLogKey(userID string) string {
	return "user:" + userID
}

// UserLog is the log key of a person's own log (alias of UserLogKey).
func UserLog(userID string) string {
	return UserLogKey(userID)
}

// ResourceLogKey is the namespaced audit_log_keys key for a `<type>:<id>` resource's log.
func ResourceLogKey(resource string) string {
	return "resource:" + resource
}
