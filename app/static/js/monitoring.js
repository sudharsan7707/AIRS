/* Live Monitoring page (`docs/13` §2).
 *
 * Reads the real event list from /api/v1/events. Nothing is faked: an empty
 * range says so, and a failed request shows the error with its request id.
 * Attributes appear only when the API included them (analyst and above); the
 * raw payload is only returned to administrators by the API itself.
 *
 * The list refreshes automatically when the shared realtime transport reports
 * an incident change (the transport itself falls back to polling, so the page
 * needs no timer of its own). Bursts are coalesced and a refresh never overlaps
 * a request already in flight; manual Refresh and the filters still work.
 */
(function (global) {
  "use strict";

  var AIRS = global.AIRS;
  var body = document.getElementById("events-body");
  if (!body) {
    return;
  }

  var form = document.getElementById("event-filters");
  var sourceSelect = form.querySelector('select[name="source_id"]');
  var errorHost = document.getElementById("events-error");
  var summary = document.getElementById("pagination-summary");
  var prevButton = document.getElementById("prev-page");
  var nextButton = document.getElementById("next-page");
  var detailPanel = document.getElementById("event-detail-panel");
  var detailBody = document.getElementById("detail-body");
  var detailTitle = document.getElementById("detail-title");

  var state = { page: 1, perPage: 25, total: 0, pages: 0 };
  var REFRESH_DEBOUNCE_MS = 400;
  var refreshTimer = null;
  var inFlight = false;
  var pending = null;

  function formatTimestamp(value) {
    if (!value) {
      return "—";
    }
    var date = new Date(value);
    if (Number.isNaN(date.getTime())) {
      return "—";
    }
    return date.toLocaleString(undefined, { timeZoneName: "short" });
  }

  function cell(text, className) {
    var td = document.createElement("td");
    td.textContent = text === null || text === undefined || text === "" ? "—" : text;
    if (className) {
      td.className = className;
    }
    return td;
  }

  function showError(message, requestId) {
    errorHost.hidden = false;
    errorHost.textContent = "";
    var box = document.createElement("div");
    box.className = "error-state";

    var title = document.createElement("p");
    title.className = "error-state__title";
    title.textContent = message;
    box.appendChild(title);

    if (requestId) {
      var meta = document.createElement("p");
      meta.className = "error-state__meta";
      meta.textContent = "Request ID: " + requestId;
      box.appendChild(meta);
    }

    var retry = document.createElement("button");
    retry.type = "button";
    retry.className = "btn btn--secondary btn--small";
    retry.textContent = "Retry";
    retry.addEventListener("click", load);
    box.appendChild(retry);

    errorHost.appendChild(box);
  }

  function clearError() {
    errorHost.hidden = true;
    errorHost.textContent = "";
  }

  function filtersToQuery() {
    var params = new URLSearchParams();
    params.set("page", String(state.page));
    params.set("per_page", String(state.perPage));

    var eventType = form.elements.event_type.value;
    if (eventType) {
      params.set("event_type", eventType);
    }
    var sourceId = form.elements.source_id.value;
    if (sourceId) {
      params.set("source_id", sourceId);
    }
    var synthetic = form.elements.is_synthetic.value;
    if (synthetic) {
      params.set("is_synthetic", synthetic);
    }
    ["from", "to"].forEach(function (name) {
      var raw = form.elements[name].value;
      if (raw) {
        var parsed = new Date(raw);
        if (!Number.isNaN(parsed.getTime())) {
          params.set(name, parsed.toISOString());
        }
      }
    });
    return params;
  }

  function renderEmpty(message) {
    body.textContent = "";
    var row = document.createElement("tr");
    var td = document.createElement("td");
    td.colSpan = 8;
    var title = document.createElement("p");
    title.className = "empty-state__title";
    title.textContent = message;
    var text = document.createElement("p");
    text.className = "empty-state__text";
    text.textContent = "Ingest events through a source token or run the demo simulator.";
    td.appendChild(title);
    td.appendChild(text);
    row.appendChild(td);
    body.appendChild(row);
  }

  function renderRows(events) {
    body.textContent = "";
    events.forEach(function (event) {
      var row = document.createElement("tr");
      row.dataset.eventId = String(event.id);

      var typeCell = cell(event.event_type);
      if (event.is_synthetic) {
        var tag = document.createElement("span");
        tag.className = "tag tag--synthetic";
        tag.textContent = "SYNTHETIC";
        typeCell.appendChild(document.createTextNode(" "));
        typeCell.appendChild(tag);
      }

      row.appendChild(cell(formatTimestamp(event.occurred_at)));
      row.appendChild(cell(formatTimestamp(event.received_at)));
      row.appendChild(cell(event.host_name));
      row.appendChild(typeCell);
      row.appendChild(cell("Source #" + event.source_id));
      row.appendChild(cell(event.username));
      row.appendChild(cell(event.source_ip, "mono"));
      row.appendChild(cell(event.destination_ip, "mono"));

      row.addEventListener("click", function () {
        body.querySelectorAll("tr.is-selected").forEach(function (selected) {
          selected.classList.remove("is-selected");
        });
        row.classList.add("is-selected");
        loadDetail(event.id);
      });
      body.appendChild(row);
    });
  }

  function renderPagination() {
    var from = state.total === 0 ? 0 : (state.page - 1) * state.perPage + 1;
    var to = Math.min(state.page * state.perPage, state.total);
    summary.textContent = state.total + " event(s) · showing " + from + "–" + to;
    prevButton.disabled = state.page <= 1;
    nextButton.disabled = state.page >= Math.max(state.pages, 1);
  }

  async function loadDetail(eventId) {
    detailPanel.hidden = false;
    detailBody.textContent = "Loading event…";
    try {
      var payload = await AIRS.request("/api/v1/events/" + eventId);
      renderDetail(payload.event);
    } catch (error) {
      detailBody.textContent = "";
      showError(error.message || "Could not load the event.", error.requestId);
      detailBody.textContent = "The event could not be loaded.";
    }
  }

  function addDetailRow(container, label, value) {
    var key = document.createElement("dt");
    key.textContent = label;
    var val = document.createElement("dd");
    if (value === null || value === undefined || value === "") {
      val.textContent = "—";
    } else {
      val.textContent = value;
    }
    container.appendChild(key);
    container.appendChild(val);
  }

  function renderDetail(event) {
    detailTitle.textContent = "Event #" + event.id + " · " + event.event_type;
    detailBody.textContent = "";

    var grid = document.createElement("dl");
    grid.className = "detail-list";
    addDetailRow(grid, "Occurred at", formatTimestamp(event.occurred_at));
    addDetailRow(grid, "Received at", formatTimestamp(event.received_at));
    addDetailRow(grid, "Host", event.host_name);
    addDetailRow(grid, "Username", event.username);
    addDetailRow(grid, "Process", event.process_name);
    addDetailRow(grid, "Source IP", event.source_ip);
    addDetailRow(grid, "Destination IP", event.destination_ip);
    addDetailRow(grid, "Severity hint", event.severity_hint);
    addDetailRow(grid, "External event id", event.external_event_id);
    addDetailRow(grid, "Data", event.is_synthetic ? "SYNTHETIC" : "Live");
    detailBody.appendChild(grid);

    var attributesTitle = document.createElement("h4");
    attributesTitle.className = "panel__title";
    attributesTitle.textContent = "Attributes";
    detailBody.appendChild(attributesTitle);

    if (event.attributes) {
      var pre = document.createElement("pre");
      pre.className = "code-block mono";
      pre.textContent = JSON.stringify(event.attributes, null, 2);
      detailBody.appendChild(pre);
    } else {
      var restricted = document.createElement("p");
      restricted.className = "panel__hint";
      restricted.textContent = "Attributes require the analyst role.";
      detailBody.appendChild(restricted);
    }

    var rawTitle = document.createElement("h4");
    rawTitle.className = "panel__title";
    rawTitle.textContent = "Raw payload";
    detailBody.appendChild(rawTitle);

    if (event.raw_payload_json) {
      var raw = document.createElement("pre");
      raw.className = "code-block mono";
      raw.textContent = JSON.stringify(event.raw_payload_json, null, 2);
      detailBody.appendChild(raw);
      if (event.raw_payload_truncated) {
        var note = document.createElement("p");
        note.className = "panel__hint";
        note.textContent = "Stored raw payload was truncated at the documented 16 KiB limit.";
        detailBody.appendChild(note);
      }
    } else {
      var rawNote = document.createElement("p");
      rawNote.className = "panel__hint";
      rawNote.textContent = event.raw_payload_available
        ? "The raw payload is available to administrators only."
        : "No raw payload was stored for this event.";
      detailBody.appendChild(rawNote);
    }
  }

  async function fetchPage(showPlaceholder) {
    clearError();
    if (showPlaceholder) {
      body.textContent = "";
      var loading = document.createElement("tr");
      var loadingCell = document.createElement("td");
      loadingCell.colSpan = 8;
      loadingCell.className = "panel__hint";
      loadingCell.textContent = "Loading events…";
      loading.appendChild(loadingCell);
      body.appendChild(loading);
    }

    try {
      var payload = await AIRS.request("/api/v1/events?" + filtersToQuery().toString());
      state.total = payload.pagination.total;
      state.pages = payload.pagination.pages;
      if (payload.data.length === 0) {
        renderEmpty("No events in this range.");
      } else {
        renderRows(payload.data);
      }
      renderPagination();
    } catch (error) {
      body.textContent = "";
      renderEmpty("Events could not be loaded.");
      showError(error.message || "Could not load events.", error.requestId);
      summary.textContent = "";
    }
  }

  /* One request at a time. A trigger that arrives mid-request is remembered and
   * replayed once, so a burst causes at most one follow-up fetch. */
  function load(options) {
    var mode = options && options.silent === true ? "silent" : "visible";
    if (inFlight) {
      if (!pending || (pending === "silent" && mode === "visible")) {
        pending = mode;
      }
      return;
    }
    inFlight = true;
    fetchPage(mode === "visible").finally(function () {
      inFlight = false;
      var next = pending;
      pending = null;
      if (next) {
        load({ silent: next === "silent" });
      }
    });
  }

  /* A burst of changes becomes one silent refresh after the debounce window. */
  function scheduleRefresh() {
    if (refreshTimer !== null) {
      return;
    }
    refreshTimer = global.setTimeout(function () {
      refreshTimer = null;
      load({ silent: true });
    }, REFRESH_DEBOUNCE_MS);
  }

  function subscribeToChanges() {
    if (!AIRS.realtime || typeof AIRS.realtime.onChange !== "function") {
      return;
    }
    AIRS.realtime.onChange(function (change) {
      var helpers = AIRS.realtimeData;
      if (
        helpers &&
        typeof helpers.shouldRefreshEvents === "function" &&
        helpers.shouldRefreshEvents(change)
      ) {
        scheduleRefresh();
      }
    });
  }

  function loadSources() {
    AIRS.request("/api/v1/sources")
      .then(function (payload) {
        payload.data.forEach(function (source) {
          var option = document.createElement("option");
          option.value = String(source.id);
          option.textContent = source.name;
          sourceSelect.appendChild(option);
        });
      })
      .catch(function () {
        /* The filter stays usable with "All sources"; the list reports the error. */
      });
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    state.page = 1;
    load();
  });

  prevButton.addEventListener("click", function () {
    if (state.page > 1) {
      state.page -= 1;
      load();
    }
  });

  nextButton.addEventListener("click", function () {
    if (state.page < state.pages) {
      state.page += 1;
      load();
    }
  });

  document.getElementById("refresh-events").addEventListener("click", load);
  document.getElementById("detail-close").addEventListener("click", function () {
    detailPanel.hidden = true;
  });

  loadSources();
  subscribeToChanges();
  load();
})(window);
