package feed

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog"
)

const (
	// pollTimeout is longer than the control plane's long-poll wait, so an idle
	// poll ends with 204, not a client timeout.
	pollTimeout    = 40 * time.Second
	maxRetryDelay  = 10 * time.Second
	maxBody        = 8 << 20
	maxReasonChars = 512
)

// Follower keeps a Source current from the control plane:
// GET {CONTROL_PLANE_URL}/internal/identity?after={revision}.
type Follower struct {
	client        *http.Client
	url           string
	replica       string
	authorizer    *Authorizer
	src           *Source
	log           zerolog.Logger
	revision      int64
	loaded        int64
	refused       int64
	refusedReason string
	retryDelay    time.Duration
}

func NewFollower(baseURL string, src *Source, log zerolog.Logger) *Follower {
	return &Follower{
		client:     &http.Client{Timeout: pollTimeout},
		url:        strings.TrimRight(baseURL, "/") + "/internal/identity",
		src:        src,
		log:        log,
		retryDelay: time.Second,
	}
}

// WithReplica sets the replica id reported on every control-plane poll for GET /status.
func (f *Follower) WithReplica(replica string) *Follower {
	f.replica = strings.TrimSpace(replica)
	return f
}

// WithAuthorizer supplies the process-environment AuthZEN PDP wiring (AUTHORIZER_*).
func (f *Follower) WithAuthorizer(a *Authorizer) *Follower {
	f.authorizer = a
	return f
}

func (f *Follower) markLoaded(rev int64) {
	f.loaded = rev
	f.revision = rev
	f.refused = 0
	f.refusedReason = ""
}

func (f *Follower) markRefused(rev int64, reason string) bool {
	if f.refused == rev {
		return false
	}
	runes := []rune(reason)
	if len(runes) > maxReasonChars {
		reason = string(runes[:maxReasonChars])
	}
	f.refused = rev
	f.refusedReason = reason
	if rev > f.revision {
		f.revision = rev
	}
	return true
}

func (f *Follower) queryValues(after *int64) url.Values {
	q := url.Values{}
	if after != nil {
		q.Set("after", strconv.FormatInt(*after, 10))
	}
	if f.replica != "" {
		q.Set("replica", f.replica)
		q.Set("loaded", strconv.FormatInt(f.loaded, 10))
		if f.refused > 0 {
			q.Set("refused", strconv.FormatInt(f.refused, 10))
			if f.refusedReason != "" {
				q.Set("reason", f.refusedReason)
			}
		}
	}
	return q
}

func (f *Follower) baseDelay() time.Duration {
	if f.retryDelay > 0 {
		return f.retryDelay
	}
	return time.Second
}

func (f *Follower) sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Load waits until the first snapshot is stored, retrying while the control
// plane is down or has no config.
func (f *Follower) Load(ctx context.Context) error {
	base := f.baseDelay()
	delay := base
	for {
		var after *int64
		if f.refused > 0 {
			r := f.refused
			after = &r
		}
		res, err := f.fetch(ctx, after)
		switch {
		case err != nil:
			f.log.Warn().Err(err).Msg("waiting for the control plane's config")
		case res.unchanged:
			delay = base
			continue
		case res.missing:
			f.log.Warn().Msg("waiting for a config: the control plane has none yet; apply plat5.yml to it")
		case res.snap != nil:
			f.src.Store(res.snap)
			f.markLoaded(res.revision)
			f.log.Info().Int64("revision", res.revision).Int("kinds", len(res.snap.Kinds)).Msg("config loaded")
			return nil
		case res.revision > 0:
			if f.markRefused(res.revision, res.refuseReason) {
				delay = base
				continue
			}
		}
		if !f.sleep(ctx, delay) {
			return ctx.Err()
		}
		delay = min(delay*2, maxRetryDelay)
	}
}

// Follow long-polls for changes until ctx ends. A snapshot identity can't use
// is skipped, and the current one stays.
func (f *Follower) Follow(ctx context.Context) {
	base := f.baseDelay()
	delay := base
	backoff := func() bool {
		if !f.sleep(ctx, delay) {
			return false
		}
		delay = min(delay*2, maxRetryDelay)
		return true
	}
	for ctx.Err() == nil {
		after := f.revision
		res, err := f.fetch(ctx, &after)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			f.log.Warn().Err(err).Msg("config poll failed; keeping current config")
			if !backoff() {
				return
			}
			continue
		}
		if res.unchanged {
			delay = base
			continue
		}
		switch {
		case res.missing:
			f.revision = 0
			f.log.Error().Msg("the control plane has no config; keeping current config")
			if !backoff() {
				return
			}
		case res.snap != nil:
			delay = base
			f.markLoaded(res.revision)
			f.src.Store(res.snap)
			f.log.Info().Int64("revision", res.revision).Int("kinds", len(res.snap.Kinds)).Msg("config reloaded")
		case res.revision == 0:
			if !backoff() {
				return
			}
		default:
			if f.markRefused(res.revision, res.refuseReason) {
				delay = base
			} else if !backoff() {
				return
			}
		}
	}
}

type fetched struct {
	revision     int64
	snap         *Snapshot
	missing      bool
	unchanged    bool
	refuseReason string
}

func (f *Follower) fetch(ctx context.Context, after *int64) (fetched, error) {
	u := f.url
	if q := f.queryValues(after); len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return fetched{}, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return fetched{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return fetched{}, err
	}

	switch resp.StatusCode {
	case http.StatusNoContent:
		return fetched{unchanged: true}, nil
	case http.StatusNotFound:
		return fetched{missing: true}, nil
	case http.StatusOK:
	default:
		return fetched{}, fmt.Errorf("control plane answered %d", resp.StatusCode)
	}

	snap, err := ParseWithAuthorizer(body, f.authorizer)
	if err != nil {
		// Move past it: the next change is still picked up.
		var head struct {
			Revision int64 `json:"revision"`
		}
		_ = json.Unmarshal(body, &head)
		f.log.Error().Err(err).Int64("revision", head.Revision).Msg("config refused; keeping current config")
		return fetched{revision: head.Revision, refuseReason: err.Error()}, nil
	}
	return fetched{revision: snap.Revision, snap: snap}, nil
}
