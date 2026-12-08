package feedhead

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	pgNotifyTimeout        = 2 * time.Second
	pgListenDialTimeout    = 5 * time.Second
	pgListenMinBackoff     = time.Second
	pgListenMaxBackoff     = 30 * time.Second
	pgListenStableDuration = 10 * time.Second
	maxChannelLen          = 63
)

func nextListenBackoff(cur time.Duration) time.Duration {
	next := cur * 2
	if next > pgListenMaxBackoff {
		return pgListenMaxBackoff
	}
	return next
}

func backoffAfterDisconnect(cur, uptime time.Duration) time.Duration {
	if uptime >= pgListenStableDuration {
		return pgListenMinBackoff
	}
	return cur
}

// Execer is satisfied by *pgxpool.Pool, *pgxpool.Conn, *pgx.Conn, and pgx.Tx.
type Execer interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

// ValidChannel reports whether ch is a safe Postgres LISTEN/NOTIFY channel name
// (1..63 lowercase ASCII letters, digits, and underscores, starting with a letter).
func ValidChannel(ch string) bool {
	if len(ch) == 0 || len(ch) > maxChannelLen {
		return false
	}
	if ch[0] < 'a' || ch[0] > 'z' {
		return false
	}
	for i := 1; i < len(ch); i++ {
		b := ch[i]
		ok := (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
		if !ok {
			return false
		}
	}
	return true
}

// PGNotify sends a best-effort Postgres NOTIFY on channel with optional payload.
// Callers should treat errors as non-fatal because periodic polling backs up
// LISTEN/NOTIFY across proxies or transient disconnects.
func PGNotify(ctx context.Context, exec Execer, channel, payload string) error {
	if exec == nil {
		return nil
	}
	if p, ok := exec.(*pgxpool.Pool); ok && p == nil {
		return nil
	}
	if !ValidChannel(channel) {
		return fmt.Errorf("invalid postgres notify channel %q", channel)
	}
	notifyCtx, cancel := context.WithTimeout(ctx, pgNotifyTimeout)
	defer cancel()
	_, err := exec.Exec(notifyCtx, `SELECT pg_notify($1, $2)`, channel, payload)
	return err
}

// Listen subscribes to a Postgres LISTEN channel using a dedicated connection
// derived from pool and invokes onNotify whenever a notification arrives (and
// once on every successful connect/reconnect so missed events are caught up).
// All connection/LISTEN errors are non-fatal: Listen logs a warning and retries
// with exponential backoff until ctx is cancelled.
func Listen(ctx context.Context, pool *pgxpool.Pool, channel string, onNotify func(payload string), log *slog.Logger) {
	if pool == nil || !ValidChannel(channel) || onNotify == nil {
		return
	}
	poolCfg := pool.Config()
	if poolCfg == nil || poolCfg.ConnConfig == nil {
		return
	}
	baseConnCfg := poolCfg.ConnConfig.Copy()
	listenSQL := "LISTEN " + pgx.Identifier{channel}.Sanitize()

	backoff := pgListenMinBackoff
	sleepBackoff := func() bool {
		timer := time.NewTimer(backoff)
		defer timer.Stop()
		backoff = nextListenBackoff(backoff)
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		}
	}

	closeConn := func(conn *pgx.Conn) {
		if conn == nil {
			return
		}
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = conn.Close(closeCtx)
	}

	for ctx.Err() == nil {
		dialCtx, cancel := context.WithTimeout(ctx, pgListenDialTimeout)
		conn, err := pgx.ConnectConfig(dialCtx, baseConnCfg.Copy())
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if log != nil {
				log.Warn("postgres LISTEN connect failed; falling back to polling",
					"channel", channel, "error_message", err.Error())
			}
			if !sleepBackoff() {
				return
			}
			continue
		}

		subCtx, subCancel := context.WithTimeout(ctx, pgListenDialTimeout)
		_, err = conn.Exec(subCtx, listenSQL)
		subCancel()
		if err != nil {
			closeConn(conn)
			if ctx.Err() != nil {
				return
			}
			if log != nil {
				log.Warn("postgres LISTEN subscribe failed; falling back to polling",
					"channel", channel, "error_message", err.Error())
			}
			if !sleepBackoff() {
				return
			}
			continue
		}

		connectedAt := time.Now()
		// Trigger a catch-up poll in case notifications fired while disconnected.
		onNotify("")

		for {
			n, err := conn.WaitForNotification(ctx)
			if err != nil {
				closeConn(conn)
				if ctx.Err() != nil {
					return
				}
				if log != nil {
					log.Warn("postgres LISTEN disconnected; falling back to polling until reconnect",
						"channel", channel, "error_message", err.Error())
				}
				backoff = backoffAfterDisconnect(backoff, time.Since(connectedAt))
				break
			}
			onNotify(n.Payload)
		}

		if !sleepBackoff() {
			return
		}
	}
}
