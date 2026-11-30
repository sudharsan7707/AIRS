/* Pure polling/transport helpers (`docs/03` §9, `docs/18` ADR-041).
 *
 * Kept free of DOM and network access so the clamping, backoff, deduplication
 * and hidden-tab rules can be tested directly under Node. `realtime.js` owns
 * the transport; this module only decides what it should do.
 */
(function (root, factory) {
  "use strict";
  var api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  }
  root.AIRS = root.AIRS || {};
  root.AIRS.realtimeData = api;
})(typeof window !== "undefined" ? window : globalThis, function () {
  "use strict";

  var MIN_INTERVAL = 5;
  var MAX_INTERVAL = 60;
  var DEFAULT_INTERVAL = 10;
  var MAX_BACKOFF = 60;
  var DRAIN_LIMIT = 200;
  var AUTH_REFUSAL = "REALTIME_AUTH_REQUIRED";
  var SERVER_DISCONNECT = "io server disconnect";
  var SERVER_RETRY_DELAY = 2000;
  /* A connection must stay live this long before another server-initiated
   * disconnect earns a fresh attempt, so a server that closes every handshake
   * immediately cannot produce a retry loop. */
  var SERVER_STABLE_DELAY = 5000;

  function clampInterval(value) {
    var number = Number(value);
    if (!Number.isFinite(number) || number <= 0) {
      return DEFAULT_INTERVAL;
    }
    return Math.max(MIN_INTERVAL, Math.min(MAX_INTERVAL, Math.round(number)));
  }

  function clampLimit(value) {
    var number = Number(value);
    if (!Number.isFinite(number) || number < 1) {
      return DRAIN_LIMIT;
    }
    return Math.max(1, Math.min(DRAIN_LIMIT, Math.round(number)));
  }

  /* Delay in milliseconds after `attempts` consecutive failures. A 429 always
   * waits for Retry-After; everything else backs off exponentially, capped at
   * min(interval x 4, 60) seconds (`docs/06` §13.2). */
  function nextDelay(options) {
    options = options || {};
    var interval = clampInterval(options.interval);
    var attempts = Math.max(0, Number(options.attempts) || 0);
    var retryAfter = Number(options.retryAfter);
    if (Number.isFinite(retryAfter) && retryAfter > 0) {
      return clampInterval(retryAfter) * 1000;
    }
    var cap = Math.min(interval * 4, MAX_BACKOFF);
    var grown = interval * Math.pow(2, Math.max(attempts, 0));
    return Math.max(MIN_INTERVAL, Math.min(grown, cap)) * 1000;
  }

  function retryAfterSeconds(value) {
    var number = Number(value);
    if (!Number.isFinite(number) || number < 0) {
      return null;
    }
    return number;
  }

  /* A full page means more changes are waiting, so drain immediately. */
  function shouldDrain(count, limit) {
    var size = clampLimit(limit);
    return Number(count) >= size;
  }

  /* Polling is only active in the fallback states; a live socket pauses it and
   * a dead session stops both transports until the user signs in again. */
  function shouldPoll(state) {
    return state !== "live" && state !== "disconnected-auth";
  }

  /* A handshake refused for want of a session is not a transport failure:
   * polling would 401 as well, so the client must stop reconnecting on a timer. */
  function shouldRetrySocket(code) {
    return code !== AUTH_REFUSAL;
  }

  /* Socket.IO does not reconnect a namespace the *server* closed, so the client
   * allows itself one controlled attempt, re-armed only after the connection
   * stayed live for `SERVER_STABLE_DELAY`. A transport failure (close, ping
   * timeout) keeps the manager's own reconnect and the polling fallback, and is
   * never routed through this helper. */
  function shouldReconnectAfterServerDisconnect(reason, attempted) {
    return reason === SERVER_DISCONNECT && !attempted;
  }

  function changeKey(change) {
    if (!change) {
      return "";
    }
    return [
      change.topic || "",
      change.entity_type || "",
      change.entity_id == null ? "" : change.entity_id,
      change.occurred_at || ""
    ].join("|");
  }

  /* A bounded, insertion-ordered set so one change is handed to the UI once. */
  function createDeduplicator(limit) {
    var size = clampLimit(limit);
    var seen = Object.create(null);
    var order = [];
    return {
      add: function (change) {
        var key = changeKey(change);
        if (!key || seen[key]) {
          return false;
        }
        seen[key] = true;
        order.push(key);
        if (order.length > size) {
          delete seen[order.shift()];
        }
        return true;
      },
      has: function (change) {
        return Boolean(seen[changeKey(change)]);
      },
      size: function () {
        return order.length;
      }
    };
  }

  /* Only changes that can accompany new telemetry are worth reloading the
   * event list: an incident created or changed by the detection engine. A
   * notification or settings change never implies new events. */
  var EVENT_REFRESH_TOPICS = ["incident.created", "incident.updated"];

  function shouldRefreshEvents(change) {
    return Boolean(change) && EVENT_REFRESH_TOPICS.indexOf(change.topic) !== -1;
  }

  /* `since` is the previous response's `now`; a manual refresh and a first
   * load both start from the server's clock instead of replaying history. */
  function nextSince(payload) {
    if (!payload || typeof payload.now !== "string") {
      return null;
    }
    return payload.now;
  }

  return {
    DEFAULT_INTERVAL: DEFAULT_INTERVAL,
    EVENT_REFRESH_TOPICS: EVENT_REFRESH_TOPICS,
    MAX_INTERVAL: MAX_INTERVAL,
    MIN_INTERVAL: MIN_INTERVAL,
    SERVER_RETRY_DELAY: SERVER_RETRY_DELAY,
    SERVER_STABLE_DELAY: SERVER_STABLE_DELAY,
    changeKey: changeKey,
    clampInterval: clampInterval,
    clampLimit: clampLimit,
    createDeduplicator: createDeduplicator,
    nextDelay: nextDelay,
    nextSince: nextSince,
    retryAfterSeconds: retryAfterSeconds,
    shouldDrain: shouldDrain,
    shouldPoll: shouldPoll,
    shouldRefreshEvents: shouldRefreshEvents,
    shouldReconnectAfterServerDisconnect: shouldReconnectAfterServerDisconnect,
    shouldRetrySocket: shouldRetrySocket
  };
});
