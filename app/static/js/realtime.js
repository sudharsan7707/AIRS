/* Transport orchestration (`docs/03` §9, `docs/06` §13, `docs/18` ADR-040/041).
 *
 * One loop decides which transport is active and reports it truthfully in the
 * top-bar indicator:
 *
 *   live          authenticated WebSocket connected; polling is stopped
 *   polling       fallback polling is retrieving changes
 *   disconnected  three consecutive failures (or an expired session)
 *
 * Change frames are identifiers only, so this module never mutates a page from
 * the payload: it dispatches an `airs:change` event and subscribers refetch the
 * authorized resource over REST. Nothing here can change server state.
 */
(function (global) {
  "use strict";

  var AIRS = global.AIRS;
  var config = document.getElementById("realtime-config");
  if (!AIRS || !config) {
    return;
  }

  var data = AIRS.realtimeData;
  var indicator = document.getElementById("connection-status");
  var refreshButton = document.getElementById("connection-refresh");

  var TOPICS = [
    "incident.created",
    "incident.updated",
    "response.updated",
    "source.status",
    "notification.created"
  ];
  var LIMIT = 200;
  var FAILURE_THRESHOLD = 3;
  var LABELS = {
    live: "Live",
    polling: "Polling",
    disconnected: "Disconnected",
    "disconnected-auth": "Disconnected"
  };

  var state = {
    socketEnabled: config.getAttribute("data-realtime-enabled") === "true",
    connection: "disconnected",
    interval: data.DEFAULT_INTERVAL,
    cursor: null,
    attempts: 0,
    timer: null,
    inFlight: false,
    hidden: Boolean(document.hidden),
    live: false,
    stopped: false,
    authFailed: false,
    /* One controlled reconnect per server-initiated namespace disconnect,
     * re-armed only once a connection has stayed live for a while. */
    serverRetry: false,
    retryTimer: null,
    stableTimer: null,
    socket: null,
    listeners: []
  };

  var seen = data.createDeduplicator(LIMIT * 4);

  function setState(name) {
    state.connection = name;
    if (!indicator) {
      return;
    }
    indicator.dataset.state = name;
    var label = indicator.querySelector(".connection__label");
    if (label) {
      label.textContent = LABELS[name] || LABELS.disconnected;
    }
    indicator.setAttribute(
      "title",
      name === "live"
        ? "Authenticated realtime connection is active"
        : name === "polling"
          ? "Realtime is unavailable; updates arrive by polling"
          : name === "disconnected-auth"
            ? "Your session has ended; sign in again"
            : "No update transport is currently working"
    );
  }

  function emitChanges(changes) {
    if (!changes || !changes.length) {
      return;
    }
    changes.forEach(function (change) {
      if (!seen.add(change)) {
        return;
      }
      state.listeners.forEach(function (listener) {
        try {
          listener(change);
        } catch (error) {
          /* A broken subscriber must not stop the loop. */
        }
      });
      document.dispatchEvent(new CustomEvent("airs:change", { detail: change }));
    });
  }

  function schedule(delay) {
    if (state.timer) {
      global.clearTimeout(state.timer);
      state.timer = null;
    }
    if (state.stopped || state.live || state.hidden) {
      return;
    }
    state.timer = global.setTimeout(poll, Math.max(delay, 0));
  }

  function clearServerRetry() {
    if (state.retryTimer) {
      global.clearTimeout(state.retryTimer);
      state.retryTimer = null;
    }
    if (state.stableTimer) {
      global.clearTimeout(state.stableTimer);
      state.stableTimer = null;
    }
  }

  /* Re-arm the single server-disconnect allowance after the connection has
   * demonstrably worked. A server that closes every handshake immediately
   * never reaches this point, so no retry loop is possible. */
  function armServerRetry() {
    if (state.stableTimer) {
      global.clearTimeout(state.stableTimer);
    }
    state.stableTimer = global.setTimeout(function () {
      state.stableTimer = null;
      state.serverRetry = false;
    }, data.SERVER_STABLE_DELAY);
  }

  function stopAll() {
    state.stopped = true;
    clearServerRetry();
    if (state.timer) {
      global.clearTimeout(state.timer);
      state.timer = null;
    }
    if (state.socket) {
      try {
        state.socket.disconnect();
      } catch (error) {
        /* already closed */
      }
    }
  }

  /* A refused session kills both transports; a timer must not retry it. The
   * manager's reconnection is switched off as well, because Socket.IO retries
   * a handshake the server refused for want of a session. */
  function setReconnection(enabled) {
    if (state.socket && state.socket.io && typeof state.socket.io.reconnection === "function") {
      state.socket.io.reconnection(enabled);
    }
  }

  function authFailure() {
    state.authFailed = true;
    stopAll();
    setReconnection(false);
    setState("disconnected-auth");
  }

  async function poll() {
    if (state.inFlight || state.stopped || state.live) {
      return;
    }
    state.inFlight = true;
    var query = "/api/v1/stream/changes?limit=" + LIMIT;
    if (state.cursor) {
      query += "&since=" + encodeURIComponent(state.cursor);
    }
    try {
      var payload = await AIRS.request(query);
      state.inFlight = false;
      state.attempts = 0;
      var changes = (payload && payload.data) || [];
      emitChanges(changes);
      state.cursor = data.nextSince(payload) || state.cursor;
      setState("polling");
      schedule(data.shouldDrain(changes.length, LIMIT) ? 0 : state.interval * 1000);
    } catch (error) {
      state.inFlight = false;
      if (error.status === 401) {
        authFailure();
        return;
      }
      state.attempts += 1;
      if (state.attempts >= FAILURE_THRESHOLD) {
        setState("disconnected");
      }
      var retryAfter = data.retryAfterSeconds(error.retryAfter);
      var delay = data.nextDelay({
        interval: state.interval,
        attempts: state.attempts,
        retryAfter: retryAfter
      });
      schedule(delay);
    }
  }

  function startPolling() {
    if (state.stopped || state.live) {
      return;
    }
    if (state.connection === "live") {
      return;
    }
    if (state.connection === "disconnected" && state.attempts >= FAILURE_THRESHOLD) {
      /* Keep retrying, but do not announce a working transport yet. */
      schedule(data.nextDelay({ interval: state.interval, attempts: state.attempts }));
      return;
    }
    if (state.connection !== "polling") {
      setState("polling");
    }
    schedule(0);
  }

  function stopPolling() {
    if (state.timer) {
      global.clearTimeout(state.timer);
      state.timer = null;
    }
  }

  async function loadInterval() {
    try {
      var payload = await AIRS.request("/api/v1/auth/me");
      var settings = (payload && payload.settings) || {};
      state.interval = data.clampInterval(settings.polling_interval_seconds);
    } catch (error) {
      if (error.status === 401) {
        authFailure();
        return;
      }
      state.interval = data.DEFAULT_INTERVAL;
    }
  }

  function connectSocket() {
    if (typeof global.io !== "function") {
      startPolling();
      return;
    }
    var socket = global.io("/realtime", {
      withCredentials: true,
      transports: ["websocket", "polling"],
      reconnection: true
    });
    state.socket = socket;

    socket.on("connect", function () {
      state.live = true;
      state.attempts = 0;
      armServerRetry();
      stopPolling();
      setState("live");
      socket.emit("subscribe", { topics: TOPICS });
    });

    socket.on("change", function (change) {
      emitChanges([change]);
    });

    socket.on("disconnect", function (reason) {
      state.live = false;
      if (state.stableTimer) {
        global.clearTimeout(state.stableTimer);
        state.stableTimer = null;
      }
      if (state.stopped) {
        return;
      }
      setState("polling");
      startPolling();
      /* Socket.IO does not reconnect a namespace the server closed, so one
       * attempt is made here. It is deliberately not a retry loop: the flag is
       * cleared only by a manual refresh or by a connection that stayed live,
       * and an auth refusal on the attempt still stops both transports. */
      if (
        !state.authFailed &&
        data.shouldReconnectAfterServerDisconnect(reason, state.serverRetry)
      ) {
        state.serverRetry = true;
        state.retryTimer = global.setTimeout(function () {
          state.retryTimer = null;
          if (state.stopped || state.live || state.authFailed) {
            return;
          }
          try {
            socket.connect();
          } catch (error) {
            /* polling remains the fallback */
          }
        }, data.SERVER_RETRY_DELAY);
      }
    });

    socket.on("connect_error", function (error) {
      state.live = false;
      var code = error && error.data && error.data.code;
      if (!data.shouldRetrySocket(code)) {
        /* The server refused the handshake because the session is gone; the
         * polling fallback would be refused too. */
        authFailure();
        return;
      }
      if (state.stopped) {
        return;
      }
      if (state.connection !== "disconnected") {
        setState("polling");
      }
      startPolling();
    });
  }

  /* The Refresh control re-probes a stopped session once: it re-enables the
   * socket and polls a single time, so a user who signed in again recovers
   * without a page reload while a dead session cannot retry on a timer. */
  function resume() {
    state.authFailed = false;
    state.stopped = false;
    state.attempts = 0;
    state.serverRetry = false;
    clearServerRetry();
    setReconnection(true);
    if (state.socketEnabled && state.socket) {
      try {
        state.socket.connect();
      } catch (error) {
        /* polling below is the fallback probe */
      }
    }
    startPolling();
  }

  function refresh() {
    state.attempts = 0;
    if (state.authFailed) {
      resume();
      return;
    }
    if (state.live) {
      return;
    }
    if (!state.stopped) {
      poll();
    }
  }

  if (refreshButton) {
    refreshButton.addEventListener("click", refresh);
  }

  document.addEventListener("visibilitychange", function () {
    state.hidden = Boolean(document.hidden);
    if (state.hidden) {
      stopPolling();
      return;
    }
    refresh();
  });

  global.addEventListener("online", function () {
    state.attempts = 0;
    refresh();
  });

  /* Public surface: state, manual refresh and change subscription. */
  AIRS.realtime = {
    refresh: refresh,
    onChange: function (listener) {
      if (typeof listener === "function") {
        state.listeners.push(listener);
      }
    },
    state: function () {
      return {
        connection: state.connection,
        interval: state.interval,
        socketEnabled: state.socketEnabled,
        live: state.live
      };
    },
    stop: stopAll
  };

  loadInterval().then(function () {
    if (state.stopped) {
      return;
    }
    if (state.socketEnabled) {
      connectSocket();
    } else {
      startPolling();
    }
  });
})(window);
