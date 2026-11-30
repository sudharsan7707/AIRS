/* Overview page (`docs/13` §1).
 *
 * Every value comes from the API: KPI tiles and response-action counts from
 * /api/v1/dashboard/summary, recent incidents from /api/v1/incidents, derived
 * source health from /api/v1/dashboard/source-health, and the session from
 * /api/v1/auth/me. Failed requests show the request id; nothing is replaced by
 * a fabricated zero.
 */
(function (global) {
  "use strict";

  var AIRS = global.AIRS;
  var kpiGrid = document.getElementById("kpi-grid");
  if (!kpiGrid) {
    return;
  }

  var rangeSelect = document.getElementById("summary-range");
  var summaryError = document.getElementById("summary-error");
  var recentHost = document.getElementById("recent-incidents");
  var severityHost = document.getElementById("severity-breakdown");
  var sourceHost = document.getElementById("source-health");
  var responseActionHost = document.getElementById("response-actions");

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

  function setKpi(name, value) {
    var node = kpiGrid.querySelector('[data-kpi="' + name + '"]');
    if (!node) {
      return;
    }
    node.classList.remove("kpi__value--empty");
    node.textContent = String(value);
  }

  function severityBadge(value) {
    var node = document.createElement("span");
    node.className = "badge badge--severity";
    node.dataset.severity = String(value).toLowerCase();
    node.textContent = String(value).toUpperCase();
    return node;
  }

  function statusBadge(value) {
    var node = document.createElement("span");
    node.className = "badge badge--incident-status";
    node.dataset.status = String(value).toLowerCase();
    node.textContent = String(value).replace("_", " ");
    return node;
  }

  function showSummaryError(message, requestId) {
    summaryError.hidden = false;
    summaryError.textContent = "";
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
    retry.addEventListener("click", loadSummary);
    box.appendChild(retry);

    summaryError.appendChild(box);
    ["incidents_in_range", "open_incidents", "events_ingested", "detections_in_range"].forEach(
      function (name) {
        var node = kpiGrid.querySelector('[data-kpi="' + name + '"]');
        if (node) {
          node.classList.add("kpi__value--empty");
          node.textContent = "Unavailable";
        }
      }
    );
  }

  function renderSeverity(openBySeverity) {
    severityHost.textContent = "";
    var list = document.createElement("dl");
    list.className = "detail-list";
    Object.keys(openBySeverity).forEach(function (severity) {
      var key = document.createElement("dt");
      key.textContent = severity;
      var value = document.createElement("dd");
      value.className = "mono";
      value.textContent = String(openBySeverity[severity]);
      list.appendChild(key);
      list.appendChild(value);
    });
    severityHost.appendChild(list);
  }

  function renderResponseActions(counts) {
    responseActionHost.textContent = "";
    var statuses = Object.keys(counts || {});
    var total = statuses.reduce(function (sum, status) {
      return sum + Number(counts[status] || 0);
    }, 0);

    if (!total) {
      var emptyTitle = document.createElement("p");
      emptyTitle.className = "empty-state__title";
      emptyTitle.textContent = "No response actions have been proposed yet.";
      var emptyText = document.createElement("p");
      emptyText.className = "empty-state__text";
      emptyText.textContent =
        "Counts appear here as soon as an action is proposed from the Response Center.";
      responseActionHost.appendChild(emptyTitle);
      responseActionHost.appendChild(emptyText);
      return;
    }

    var table = document.createElement("table");
    table.className = "table";
    var head = document.createElement("thead");
    var headRow = document.createElement("tr");
    ["Status", "Actions"].forEach(function (label) {
      var th = document.createElement("th");
      th.scope = "col";
      th.textContent = label;
      headRow.appendChild(th);
    });
    head.appendChild(headRow);
    table.appendChild(head);

    var tbody = document.createElement("tbody");
    statuses.forEach(function (status) {
      var count = Number(counts[status] || 0);
      if (!count) {
        return;
      }
      var row = document.createElement("tr");
      var statusCell = document.createElement("td");
      statusCell.appendChild(statusBadge(status));
      row.appendChild(statusCell);
      var countCell = document.createElement("td");
      countCell.className = "mono";
      countCell.textContent = String(count);
      row.appendChild(countCell);
      tbody.appendChild(row);
    });
    table.appendChild(tbody);

    var wrap = document.createElement("div");
    wrap.className = "table-wrap";
    wrap.appendChild(table);
    responseActionHost.appendChild(wrap);
  }

  async function loadSummary() {
    summaryError.hidden = true;
    summaryError.textContent = "";
    var range = rangeSelect ? rangeSelect.value : "24h";
    try {
      var payload = await AIRS.request(
        "/api/v1/dashboard/summary?range=" + encodeURIComponent(range)
      );
      setKpi("incidents_in_range", payload.incidents_in_range);
      setKpi("open_incidents", payload.open_incidents);
      setKpi("events_ingested", payload.events_ingested);
      setKpi("detections_in_range", payload.detections_in_range);
      renderSeverity(payload.open_by_severity || {});
      renderResponseActions(payload.response_actions || {});
    } catch (error) {
      showSummaryError(error.message || "Could not load the summary.", error.requestId);
      severityHost.textContent = "Severity counts unavailable.";
      responseActionHost.textContent = "Response action counts unavailable.";
    }
  }

  async function loadRecentIncidents() {
    recentHost.textContent = "";
    try {
      var payload = await AIRS.request(
        "/api/v1/incidents?per_page=5&sort=-last_seen_at"
      );
      if (!payload.data.length) {
        var emptyTitle = document.createElement("p");
        emptyTitle.className = "empty-state__title";
        emptyTitle.textContent = "No incidents in this range.";
        var emptyText = document.createElement("p");
        emptyText.className = "empty-state__text";
        emptyText.textContent =
          "Incidents appear when a detection rule fires on persisted events.";
        recentHost.appendChild(emptyTitle);
        recentHost.appendChild(emptyText);
        return;
      }

      var list = document.createElement("ul");
      list.className = "incident-list";
      payload.data.forEach(function (incident) {
        var item = document.createElement("li");
        item.className = "incident-list__item";

        var title = document.createElement("a");
        title.className = "incident-list__title";
        title.href = "/incidents";
        title.textContent = "#" + incident.id + " · " + incident.title;
        item.appendChild(title);

        var meta = document.createElement("div");
        meta.className = "incident-list__meta";
        meta.appendChild(severityBadge(incident.severity));
        meta.appendChild(statusBadge(incident.status));
        var stamp = document.createElement("span");
        stamp.className = "panel__hint";
        stamp.textContent = "last seen " + formatTimestamp(incident.last_seen_at);
        meta.appendChild(stamp);
        item.appendChild(meta);
        list.appendChild(item);
      });
      recentHost.appendChild(list);
    } catch (error) {
      recentHost.textContent = error.message || "Recent incidents could not be loaded.";
    }
  }

  function healthBadge(health, reason) {
    var node = document.createElement("span");
    node.className = "badge badge--status";
    node.dataset.status = health;
    node.textContent = String(health).replace(/_/g, " ");
    if (reason) {
      node.title = reason;
    }
    return node;
  }

  async function loadSources() {
    sourceHost.textContent = "";
    try {
      var payload = await AIRS.request("/api/v1/dashboard/source-health");
      if (!payload.data.length) {
        var emptyTitle = document.createElement("p");
        emptyTitle.className = "empty-state__title panel__body";
        emptyTitle.textContent = "No data sources configured.";
        var emptyText = document.createElement("p");
        emptyText.className = "empty-state__text panel__body";
        emptyText.textContent =
          "Derived health appears after a source reports its first event.";
        sourceHost.appendChild(emptyTitle);
        sourceHost.appendChild(emptyText);
        return;
      }

      var wrap = document.createElement("div");
      wrap.className = "table-wrap";
      var table = document.createElement("table");
      table.className = "table";
      var head = document.createElement("thead");
      var headRow = document.createElement("tr");
      ["Source", "Type", "Mode", "Status", "Health", "Last seen", "Events"].forEach(
        function (label) {
          var th = document.createElement("th");
          th.scope = "col";
          th.textContent = label;
          headRow.appendChild(th);
        }
      );
      head.appendChild(headRow);
      table.appendChild(head);

      var tbody = document.createElement("tbody");
      payload.data.forEach(function (source) {
        var row = document.createElement("tr");
        [source.name, source.source_type, source.mode].forEach(function (value) {
          var td = document.createElement("td");
          td.textContent = value;
          row.appendChild(td);
        });
        var statusCell = document.createElement("td");
        var status = document.createElement("span");
        status.className = "badge badge--status";
        status.dataset.status = source.status;
        status.textContent = source.status;
        statusCell.appendChild(status);
        row.appendChild(statusCell);
        var healthCell = document.createElement("td");
        healthCell.appendChild(healthBadge(source.health, source.health_reason));
        row.appendChild(healthCell);
        var seen = document.createElement("td");
        seen.textContent = source.last_seen_at
          ? formatTimestamp(source.last_seen_at)
          : "Never";
        row.appendChild(seen);
        var count = document.createElement("td");
        count.className = "mono";
        count.textContent = String(source.event_count);
        row.appendChild(count);
        tbody.appendChild(row);
      });
      table.appendChild(tbody);
      wrap.appendChild(table);
      sourceHost.appendChild(wrap);
    } catch (error) {
      sourceHost.textContent = error.message || "Source health could not be loaded.";
    }
  }

  /* Session panel (Milestone 2 behaviour, unchanged). */
  var panel = document.getElementById("session-panel");
  var details = document.getElementById("session-details");
  var sessionError = document.getElementById("session-error");

  function setField(name, value) {
    if (!details) {
      return;
    }
    var node = details.querySelector('[data-field="' + name + '"]');
    if (node) {
      node.textContent = value;
    }
  }

  async function loadSession() {
    if (!panel) {
      return;
    }
    try {
      var data = await AIRS.request(panel.dataset.sessionEndpoint);
      setField("username", data.user.username);
      setField("role", data.user.role);
      setField("permissions", data.permissions.length + " granted");
      setField("last_login_at", formatTimestamp(data.user.last_login_at));
      details.title = data.permissions.join(", ");
    } catch (error) {
      setField("permissions", "Unknown");
      setField("last_login_at", "Unknown");
      if (sessionError) {
        sessionError.hidden = false;
        sessionError.textContent = error.message || "Could not load the session.";
      }
    }
  }

  if (rangeSelect) {
    rangeSelect.addEventListener("change", loadSummary);
  }

  loadSummary();
  loadRecentIncidents();
  loadSources();
  loadSession();
})(window);
