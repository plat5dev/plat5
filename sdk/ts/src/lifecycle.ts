export const DEFAULT_LIFECYCLE_TIMEOUT_MS = 40_000;
export const DEFAULT_LIFECYCLE_RETRY_MS = 5_000;

const MAX_LIFECYCLE_RESPONSE_BYTES = 4 * 1024 * 1024;
const MAX_LIFECYCLE_ERROR_BYTES = 64 * 1024;
const FAST_EMPTY_POLL_THRESHOLD_MS = 1_000;
const FAST_EMPTY_POLL_BACKOFF_MS = 250;

export interface LifecycleEvent {
  id: string;
  type: string;
  kind?: string;
  node_id?: string;
  parent_id?: string | null;
  member_id?: string;
  member_type?: string;
  root_id?: string;
  user_id?: string;
  creator_member_id?: string;
  request_id?: string;
  occurred_at: string;
}

export interface LifecyclePage {
  events: LifecycleEvent[];
  hasMore: boolean;
}

export interface CursorResetInfo {
  previousCursor?: string;
  reason?: string;
  timeline?: string;
}

export class CursorAheadError extends Error {
  readonly status = 409;
  readonly code = "CURSOR_AHEAD";
  readonly reason?: string;
  readonly timeline?: string;

  constructor(reason?: string, timeline?: string) {
    super(
      reason
        ? `lifecycle cursor reset required (${reason})`
        : "lifecycle cursor ahead or timeline mismatch",
    );
    this.name = "CursorAheadError";
    this.reason = reason;
    this.timeline = timeline;
  }
}

export class LifecycleHttpError extends Error {
  readonly status: number;
  readonly code?: string;

  constructor(status: number, code?: string, message?: string) {
    super(
      code
        ? `lifecycle log returned ${status} (${code}): ${message ?? ""}`.trim()
        : `lifecycle log returned ${status}`,
    );
    this.name = "LifecycleHttpError";
    this.status = status;
    this.code = code;
  }
}

export interface FetchLifecyclePageOptions {
  identityInternalUrl: string;
  after?: string;
  types?: readonly string[];
  limit?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
}

export interface FollowLifecycleEventsOptions {
  identityInternalUrl: string;
  after?: string;
  types?: readonly string[];
  limit?: number;
  timeoutMs?: number;
  retryDelayMs?: number;
  signal?: AbortSignal;
  fetch?: typeof globalThis.fetch;
  onEvents: (
    events: LifecycleEvent[],
    meta: { hasMore: boolean },
  ) => Promise<void> | void;
  onReset?: (info: CursorResetInfo) => Promise<void> | void;
  onError?: (error: unknown) => Promise<void> | void;
}

interface Plat5ErrorEnvelope {
  error?: {
    code?: string;
    message?: string;
    details?: {
      reason?: string;
      timeline?: string;
    };
  };
}

function buildEventsUrl(
  baseUrl: string,
  after?: string,
  types?: readonly string[],
  limit?: number,
): string {
  const url = new URL(`${baseUrl.replace(/\/+$/, "")}/internal/events`);
  if (after) {
    url.searchParams.set("after", after);
  }
  if (limit !== undefined && limit > 0) {
    url.searchParams.set("limit", String(limit));
  }
  if (types && types.length > 0) {
    url.searchParams.set("types", types.join(","));
  }
  return url.toString();
}

function sleepAbortable(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

async function readResponseJsonBounded(
  res: Response,
  signal: AbortSignal,
  maxBytes: number,
): Promise<unknown> {
  if (signal.aborted) {
    throw signal.reason ?? new Error("lifecycle request aborted");
  }
  if (!res.body) {
    return res.json();
  }
  const reader = res.body.getReader();
  const onAbort = () => {
    reader.cancel(signal.reason).catch(() => {});
  };
  signal.addEventListener("abort", onAbort, { once: true });

  const chunks: Uint8Array[] = [];
  let total = 0;
  let finished = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (signal.aborted) {
        finished = true;
        throw signal.reason ?? new Error("lifecycle request aborted");
      }
      if (done) {
        finished = true;
        break;
      }
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          finished = true;
          throw new Error(`lifecycle response exceeds ${maxBytes} bytes`);
        }
        chunks.push(value);
      }
    }
  } catch (err) {
    if (!finished) {
      await reader.cancel().catch(() => {});
    }
    throw err;
  } finally {
    signal.removeEventListener("abort", onAbort);
    reader.releaseLock();
  }
  const text = Buffer.concat(chunks, total).toString("utf8");
  return JSON.parse(text);
}

/**
 * Performs a single bounded-timeout long-poll request to
 * `GET {identityInternalUrl}/internal/events`.
 *   - 200 OK -> returns `{ events, hasMore }`
 *   - 204 No Content -> returns `{ events: [], hasMore: false }`
 *   - 409 CURSOR_AHEAD -> throws `CursorAheadError`
 */
export async function fetchLifecyclePage(
  options: FetchLifecyclePageOptions,
): Promise<LifecyclePage> {
  const fetchFn = options.fetch ?? globalThis.fetch;
  const timeoutMs =
    options.timeoutMs !== undefined && options.timeoutMs > 0
      ? options.timeoutMs
      : DEFAULT_LIFECYCLE_TIMEOUT_MS;
  const url = buildEventsUrl(
    options.identityInternalUrl,
    options.after,
    options.types,
    options.limit,
  );

  const controller = new AbortController();
  const onParentAbort = () => controller.abort(options.signal?.reason);
  if (options.signal) {
    if (options.signal.aborted) {
      controller.abort(options.signal.reason);
    } else {
      options.signal.addEventListener("abort", onParentAbort, { once: true });
    }
  }
  const timer = setTimeout(() => {
    controller.abort(
      new Error(`lifecycle request timed out after ${timeoutMs}ms`),
    );
  }, timeoutMs);

  try {
    const res = await fetchFn(url, {
      method: "GET",
      signal: controller.signal,
    });

    if (res.status === 204) {
      await res.body?.cancel().catch(() => {});
      return { events: [], hasMore: false };
    }

    if (res.status === 409) {
      let env: Plat5ErrorEnvelope | undefined;
      try {
        env = (await readResponseJsonBounded(
          res,
          controller.signal,
          MAX_LIFECYCLE_ERROR_BYTES,
        )) as Plat5ErrorEnvelope;
      } catch (err) {
        if (controller.signal.aborted) {
          throw err;
        }
        env = undefined;
      }
      const code = env?.error?.code;
      if (code === "CURSOR_AHEAD") {
        throw new CursorAheadError(
          env?.error?.details?.reason,
          env?.error?.details?.timeline,
        );
      }
      throw new LifecycleHttpError(res.status, code, env?.error?.message);
    }

    if (res.status !== 200) {
      let env: Plat5ErrorEnvelope | undefined;
      try {
        env = (await readResponseJsonBounded(
          res,
          controller.signal,
          MAX_LIFECYCLE_ERROR_BYTES,
        )) as Plat5ErrorEnvelope;
      } catch (err) {
        if (controller.signal.aborted) {
          throw err;
        }
        env = undefined;
      }
      throw new LifecycleHttpError(
        res.status,
        env?.error?.code,
        env?.error?.message,
      );
    }

    const body = (await readResponseJsonBounded(
      res,
      controller.signal,
      MAX_LIFECYCLE_RESPONSE_BYTES,
    )) as {
      events?: unknown;
      has_more?: unknown;
    };
    if (!Array.isArray(body.events)) {
      throw new Error("lifecycle response missing events array");
    }
    for (let i = 0; i < body.events.length; i++) {
      const ev = body.events[i] as Partial<LifecycleEvent> | null | undefined;
      if (!ev || typeof ev.id !== "string" || ev.id.trim() === "") {
        throw new Error(`lifecycle response event[${i}] missing id`);
      }
    }
    return {
      events: body.events as LifecycleEvent[],
      hasMore: Boolean(body.has_more),
    };
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener("abort", onParentAbort);
  }
}

/**
 * Long-polls `GET {identityInternalUrl}/internal/events` until `signal` is
 * aborted.
 *
 * - `200 OK`: passes events to `onEvents`, advances cursor only after
 *   `onEvents` resolves, and polls again immediately.
 * - `204 No Content` / empty `200 OK`: keeps the same cursor; backs off up to
 *   250ms (capped to `retryDelayMs`) if the response returned faster than 1s.
 * - `409 CURSOR_AHEAD`: invokes `onReset`, clears cursor to start from the
 *   first event, and replays (sleeping `retryDelayMs` when cursor was already
 *   empty or on consecutive resets).
 * - Transient fetch or handler errors: invokes `onError` (if provided), sleeps
 *   `retryDelayMs`, and retries.
 */
export async function followLifecycleEvents(
  options: FollowLifecycleEventsOptions,
): Promise<void> {
  const retryDelayMs =
    options.retryDelayMs !== undefined && options.retryDelayMs > 0
      ? options.retryDelayMs
      : DEFAULT_LIFECYCLE_RETRY_MS;
  let cursor = options.after;
  let consecutiveResets = 0;

  while (!options.signal?.aborted) {
    const pollStart = Date.now();
    let page: LifecyclePage;
    try {
      page = await fetchLifecyclePage({
        identityInternalUrl: options.identityInternalUrl,
        after: cursor,
        types: options.types,
        limit: options.limit,
        timeoutMs: options.timeoutMs,
        signal: options.signal,
        fetch: options.fetch,
      });
    } catch (err) {
      if (options.signal?.aborted) {
        return;
      }
      if (err instanceof CursorAheadError) {
        const prev = cursor;
        consecutiveResets++;
        if (options.onReset) {
          await options.onReset({
            previousCursor: prev,
            reason: err.reason,
            timeline: err.timeline,
          });
        }
        cursor = undefined;
        if (!prev || consecutiveResets > 1) {
          await sleepAbortable(retryDelayMs, options.signal);
        }
        continue;
      }
      if (options.onError) {
        await options.onError(err);
      }
      await sleepAbortable(retryDelayMs, options.signal);
      continue;
    }

    if (page.events.length === 0) {
      if (Date.now() - pollStart < FAST_EMPTY_POLL_THRESHOLD_MS) {
        await sleepAbortable(
          Math.min(FAST_EMPTY_POLL_BACKOFF_MS, retryDelayMs),
          options.signal,
        );
      }
      continue;
    }

    try {
      await options.onEvents(page.events, { hasMore: page.hasMore });
    } catch (err) {
      if (options.signal?.aborted) {
        return;
      }
      if (options.onError) {
        await options.onError(err);
      }
      await sleepAbortable(retryDelayMs, options.signal);
      continue;
    }

    consecutiveResets = 0;
    const lastId = page.events[page.events.length - 1]?.id;
    if (lastId) {
      cursor = lastId;
    }
  }
}
