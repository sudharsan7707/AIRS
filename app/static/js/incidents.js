/* Incidents page (`docs/13` §3).
 *
 * Reads persisted incidents from /api/v1/incidents, shows the detection
 * explanation, evidence, related events, and timeline, and lets analysts and
 * admins change status. Nothing is fabricated: empty results say so, failures
 * show the request id, and closing an incident always requires a reason.
 */
(function (global) {
  "use strict";

  var AIRS = global.AIRS;
  var body = document.getElementById("incidents-body");
  if (!body) {
    return;
  }

  var form = document.getElementById("incident-filters");
  var errorHost = document.getElementById("incidents-error");
  var summary = document.getElementById("pagination-summary");
  var prevButton = document.getElementById("prev-page");
  var nextButton = document.getElementById("next-page");
  var detailPanel = document.getElementById("incident-detail-panel");
  var detailBody = document.getElementById("detail-body");
  var detailTitle = document.getElementById("detail-title");
  var pageConfig = document.getElementById("page-config");
  var canUpdate = Boolean(pageConfig) && pageConfig.dataset.canUpdate === "true";

  var state = { page: 1, perPage: 25, total: 0, pages: 0, selected: null };
  var ALLOWED_TRANSITIONS = {
    open: ["investigating"],
    investigating: ["contained", "resolved", "false_positive"],
    contained: ["investigating", "resolved", "false_positive"],
    resolved: [],
    false_positive: []
  };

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

    ["severity", "status", "category"].forEach(function (name) {
      var value = form.elements[name].value;
      if (value) {
        params.set(name, value);
      }
    });
    var query = form.elements.q.value.trim();
    if (query) {
      params.set("q", query);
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
    text.textContent =
      "Incidents are created when a detection rule fires on a persisted event. " +
      "Run a demo scenario or ingest events through a source token.";
    td.appendChild(title);
    td.appendChild(text);
    row.appendChild(td);
    body.appendChild(row);
  }

  function renderRows(incidents) {
    body.textContent = "";
    incidents.forEach(function (incident) {
      var row = document.createElement("tr");
      row.dataset.incidentId = String(incident.id);
      if (state.selected === incident.id) {
        row.classList.add("is-selected");
      }

      row.appendChild(cell("#" + incident.id, "mono"));

      var titleCell = cell(incident.title);
      if (incident.event_count) {
        var eventsTag = document.createElement("span");
        eventsTag.className = "tag tag--synthetic";
        eventsTag.textContent = incident.event_count + " EVENT(S)";
        titleCell.appendChild(document.createTextNode(" "));
        titleCell.appendChild(eventsTag);
      }
      row.appendChild(titleCell);

      row.appendChild(cell(incident.category));
      var severityCell = document.createElement("td");
      severityCell.appendChild(severityBadge(incident.severity));
      row.appendChild(severityCell);
      var statusCell = document.createElement("td");
      statusCell.appendChild(statusBadge(incident.status));
      row.appendChild(statusCell);
      row.appendChild(cell(Number(incident.confidence).toFixed(2), "mono"));
      row.appendChild(cell(formatTimestamp(incident.first_seen_at)));
      row.appendChild(cell(formatTimestamp(incident.last_seen_at)));

      row.addEventListener("click", function () {
        state.selected = incident.id;
        body.querySelectorAll("tr.is-selected").forEach(function (selected) {
          selected.classList.remove("is-selected");
        });
        row.classList.add("is-selected");
        loadDetail(incident.id);
      });
      body.appendChild(row);
    });
  }

  function renderPagination() {
    var from = state.total === 0 ? 0 : (state.page - 1) * state.perPage + 1;
    var to = Math.min(state.page * state.perPage, state.total);
    summary.textContent = state.total + " incident(s) · showing " + from + "–" + to;
    prevButton.disabled = state.page <= 1;
    nextButton.disabled = state.page >= Math.max(state.pages, 1);
  }

  function addRow(container, label, value) {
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

  function section(title) {
    var heading = document.createElement("h4");
    heading.className = "panel__title detail-section__title";
    heading.textContent = title;
    return heading;
  }

  function renderDetection(detection) {
    var item = document.createElement("div");
    item.className = "evidence-card";

    var top = document.createElement("p");
    top.className = "evidence-card__meta";
    var rule = detection.rule || {};
    top.textContent =
      "Rule " +
      (rule.rule_key || "unknown") +
      " v" +
      (rule.version || detection.rule_version) +
      " · severity " +
      detection.severity +
      " · confidence " +
      Number(detection.confidence).toFixed(2) +
      " · detected " +
      formatTimestamp(detection.created_at);
    item.appendChild(top);

    var reason = document.createElement("p");
    reason.className = "evidence-card__reason";
    reason.textContent = detection.reason;
    item.appendChild(reason);

    var evidence = detection.evidence || {};
    var factors = evidence.contributing_factors || [];
    if (factors.length) {
      var factorsList = document.createElement("ul");
      factorsList.className = "evidence-card__factors";
      factors.forEach(function (factor) {
        var li = document.createElement("li");
        li.textContent = factor.factor.replace(/_/g, " ") + " (+" + factor.weight + ")";
        factorsList.appendChild(li);
      });
      item.appendChild(factorsList);
    }

    var threshold = evidence.threshold_summary;
    if (threshold) {
      var pre = document.createElement("pre");
      pre.className = "code-block mono";
      pre.textContent = JSON.stringify(
        { matched_fields: evidence.matched_fields, threshold_summary: threshold },
        null,
        2
      );
      item.appendChild(pre);
    }
    return item;
  }

  function renderUpdateForm(incident) {
    var wrapper = document.createElement("div");
    wrapper.className = "incident-update";
    wrapper.appendChild(section("Update incident"));

    var allowed = ALLOWED_TRANSITIONS[incident.status] || [];
    if (!allowed.length) {
      var closed = document.createElement("p");
      closed.className = "panel__hint";
      closed.textContent =
        "This incident is closed. Closed incidents are never reopened; a new occurrence " +
        "creates a new incident.";
      wrapper.appendChild(closed);
      return wrapper;
    }

    var note = document.createElement("p");
    note.className = "panel__hint";
    note.textContent =
      "Allowed next status: " + allowed.join(", ") + ". Closing as resolved or " +
      "false_positive requires a reason of at least 3 characters.";
    wrapper.appendChild(note);

    var formNode = document.createElement("form");
    formNode.className = "form incident-update__form";

    var statusField = document.createElement("label");
    statusField.className = "field";
    var statusLabel = document.createElement("span");
    statusLabel.className = "field__label";
    statusLabel.textContent = "New status";
    var statusSelect = document.createElement("select");
    statusSelect.className = "input";
    statusSelect.name = "status";
    var placeholder = document.createElement("option");
    placeholder.value = "";
    placeholder.textContent = "Keep current status";
    statusSelect.appendChild(placeholder);
    allowed.forEach(function (value) {
      var option = document.createElement("option");
      option.value = value;
      option.textContent = value;
      statusSelect.appendChild(option);
    });
    statusField.appendChild(statusLabel);
    statusField.appendChild(statusSelect);

    var reasonField = document.createElement("label");
    reasonField.className = "field";
    var reasonLabel = document.createElement("span");
    reasonLabel.className = "field__label";
    reasonLabel.textContent = "Reason (required when closing)";
    var reasonInput = document.createElement("input");
    reasonInput.className = "input";
    reasonInput.type = "text";
    reasonInput.name = "reason";
    reasonInput.maxLength = 500;
    reasonField.appendChild(reasonLabel);
    reasonField.appendChild(reasonInput);

    var assignField = document.createElement("label");
    assignField.className = "field";
    var assignLabel = document.createElement("span");
    assignLabel.className = "field__label";
    assignLabel.textContent = "Assign to user id (optional)";
    var assignInput = document.createElement("input");
    assignInput.className = "input";
    assignInput.type = "number";
    assignInput.min = "1";
    assignInput.name = "assigned_to";
    assignInput.placeholder = "leave empty to keep";
    assignField.appendChild(assignLabel);
    assignField.appendChild(assignInput);

    var summaryField = document.createElement("label");
    summaryField.className = "field";
    var summaryLabel = document.createElement("span");
    summaryLabel.className = "field__label";
    summaryLabel.textContent = "Summary note (optional)";
    var summaryInput = document.createElement("input");
    summaryInput.className = "input";
    summaryInput.type = "text";
    summaryInput.name = "summary";
    summaryInput.maxLength = 2000;
    summaryField.appendChild(summaryLabel);
    summaryField.appendChild(summaryInput);

    var actions = document.createElement("div");
    actions.className = "form__actions";
    var submit = document.createElement("button");
    submit.type = "submit";
    submit.className = "btn btn--primary btn--small";
    submit.textContent = "Save update";
    actions.appendChild(submit);

    var message = document.createElement("p");
    message.className = "panel__hint";
    message.hidden = true;

    formNode.appendChild(statusField);
    formNode.appendChild(reasonField);
    formNode.appendChild(assignField);
    formNode.appendChild(summaryField);
    formNode.appendChild(actions);
    formNode.appendChild(message);
    wrapper.appendChild(formNode);

    formNode.addEventListener("submit", async function (event) {
      event.preventDefault();
      submit.disabled = true;
      message.hidden = true;

      var payload = {};
      if (statusSelect.value) {
        payload.status = statusSelect.value;
      }
      if (reasonInput.value.trim()) {
        payload.reason = reasonInput.value.trim();
      }
      if (assignInput.value) {
        payload.assigned_to = Number(assignInput.value);
      }
      if (summaryInput.value.trim()) {
        payload.summary = summaryInput.value.trim();
      }
      if (!Object.keys(payload).length) {
        message.hidden = false;
        message.textContent = "Choose a status or enter a change first.";
        submit.disabled = false;
        return;
      }

      try {
        var response = await AIRS.request("/api/v1/incidents/" + incident.id, {
          method: "PATCH",
          body: payload
        });
        AIRS.toast("Incident #" + incident.id + " updated.");
        renderDetail(response.incident);
        load();
      } catch (error) {
        message.hidden = false;
        message.textContent =
          (error.message || "The update failed.") +
          (error.requestId ? " (request " + error.requestId + ")" : "");
        submit.disabled = false;
      }
    });

    return wrapper;
  }

  function renderTimeline(entries) {
    var list = document.createElement("ol");
    list.className = "timeline";
    entries.forEach(function (entry) {
      var item = document.createElement("li");
      item.className = "timeline__item";

      var stamp = document.createElement("span");
      stamp.className = "timeline__time mono";
      var value =
        entry.occurred_at ||
        entry.detected_at ||
        entry.created_at ||
        entry.approved_at ||
        entry.completed_at ||
        entry.closed_at;
      stamp.textContent = formatTimestamp(value);
      item.appendChild(stamp);

      var text = document.createElement("span");
      text.className = "timeline__text";
      if (entry.type === "event") {
        text.textContent =
          "Event: " + entry.event_type + (entry.host_name ? " on " + entry.host_name : "");
      } else if (entry.type === "detection") {
        text.textContent =
          "Detection: " + entry.severity + " · " + String(entry.reason).slice(0, 160);
      } else if (entry.type === "audit") {
        var details = entry.details || {};
        var detailText = details.status ? " · status " + details.status : "";
        text.textContent = "Audit: " + entry.action + " (" + entry.outcome + ")" + detailText;
      } else if (entry.type === "response") {
        text.textContent =
          "Response: " + entry.action_type + " · " + entry.status +
          (entry.policy_decision ? " · policy " + entry.policy_decision : "") +
          (entry.summary ? " · " + entry.summary : "");
      } else {
        text.textContent =
          "Incident " + entry.lifecycle + " · status " + entry.status +
          (entry.reason ? " · " + entry.reason : "");
      }
      item.appendChild(text);
      list.appendChild(item);
    });
    return list;
  }

  function loadActions(incidentId, host) {
    AIRS.request("/api/v1/responses?incident_id=" + incidentId)
      .then(function (payload) {
        host.textContent = "";
        if (!payload.data.length) {
          var none = document.createElement("p");
          none.className = "panel__hint";
          none.textContent = "No response actions have been proposed for this incident.";
          host.appendChild(none);
          return;
        }
        var list = document.createElement("ul");
        list.className = "timeline";
        payload.data.forEach(function (action) {
          var item = document.createElement("li");
          item.className = "timeline__item";
          var text = document.createElement("span");
          text.className = "timeline__text";
          text.textContent =
            action.action_type + " · " + action.status + " · " + action.mode +
            (action.result && action.result.summary ? " · " + action.result.summary : "");
          item.appendChild(text);
          list.appendChild(item);
        });
        host.appendChild(list);
      })
      .catch(function (error) {
        host.textContent = error.message || "Response actions could not be loaded.";
      });
  }

  function renderDetail(incident) {
    state.selected = incident.id;
    detailPanel.hidden = false;
    detailTitle.textContent = "Incident #" + incident.id + " · " + incident.title;
    detailBody.textContent = "";

    var meta = document.createElement("dl");
    meta.className = "detail-list";
    addRow(meta, "Status", incident.status);
    addRow(meta, "Severity", incident.severity);
    addRow(meta, "Category", incident.category);
    addRow(meta, "Confidence", Number(incident.confidence).toFixed(2));
    addRow(meta, "First seen", formatTimestamp(incident.first_seen_at));
    addRow(meta, "Last seen", formatTimestamp(incident.last_seen_at));
    addRow(meta, "Closed at", formatTimestamp(incident.closed_at));
    addRow(
      meta,
      "Assigned analyst",
      incident.assigned_to ? incident.assigned_to.username : "Unassigned"
    );
    addRow(meta, "Closure reason", incident.closure_reason);
    addRow(meta, "Incident key", incident.incident_key);
    detailBody.appendChild(meta);

    detailBody.appendChild(section("Why this was detected"));
    var explanation = document.createElement("p");
    explanation.className = "panel__text";
    explanation.textContent = incident.summary;
    detailBody.appendChild(explanation);

    detailBody.appendChild(section("Detections (" + incident.detections.length + ")"));
    if (!incident.detections.length) {
      var none = document.createElement("p");
      none.className = "panel__hint";
      none.textContent = "No detections are linked to this incident.";
      detailBody.appendChild(none);
    } else {
      incident.detections.forEach(function (detection) {
        detailBody.appendChild(renderDetection(detection));
      });
    }

    detailBody.appendChild(section("Related events (" + incident.events.length + ")"));
    var table = document.createElement("div");
    table.className = "table-wrap";
    var tableNode = document.createElement("table");
    tableNode.className = "table";
    var head = document.createElement("thead");
    var headRow = document.createElement("tr");
    ["Occurred", "Type", "Host", "User", "Source IP", "Data"].forEach(function (label) {
      var th = document.createElement("th");
      th.scope = "col";
      th.textContent = label;
      headRow.appendChild(th);
    });
    head.appendChild(headRow);
    tableNode.appendChild(head);

    var tbody = document.createElement("tbody");
    incident.events.forEach(function (event) {
      var row = document.createElement("tr");
      row.appendChild(cell(formatTimestamp(event.occurred_at)));
      row.appendChild(cell(event.event_type));
      row.appendChild(cell(event.host_name));
      row.appendChild(cell(event.username));
      row.appendChild(cell(event.source_ip, "mono"));
      row.appendChild(cell(event.is_synthetic ? "SYNTHETIC" : "Live"));
      tbody.appendChild(row);
    });
    tableNode.appendChild(tbody);
    table.appendChild(tableNode);
    detailBody.appendChild(table);

    detailBody.appendChild(section("Response actions"));
    var actionsHost = document.createElement("div");
    actionsHost.className = "actions-host";
    actionsHost.textContent = "Loading response actions…";
    detailBody.appendChild(actionsHost);
    loadActions(incident.id, actionsHost);

    detailBody.appendChild(section("Timeline"));
    var timelineHost = document.createElement("div");
    timelineHost.className = "timeline-host";
    timelineHost.textContent = "Loading timeline…";
    detailBody.appendChild(timelineHost);

    if (canUpdate) {
      detailBody.appendChild(renderUpdateForm(incident));
    } else {
      detailBody.appendChild(section("Update incident"));
      var readOnly = document.createElement("p");
      readOnly.className = "panel__hint";
      readOnly.textContent = "Read-only: changing an incident requires the analyst role.";
      detailBody.appendChild(readOnly);
    }

    AIRS.request("/api/v1/incidents/" + incident.id + "/timeline")
      .then(function (payload) {
        timelineHost.textContent = "";
        timelineHost.appendChild(renderTimeline(payload.data));
      })
      .catch(function (error) {
        timelineHost.textContent =
          error.message || "The timeline could not be loaded.";
      });
  }

  async function loadDetail(incidentId) {
    detailPanel.hidden = false;
    detailBody.textContent = "Loading incident…";
    try {
      var payload = await AIRS.request("/api/v1/incidents/" + incidentId);
      renderDetail(payload.incident);
    } catch (error) {
      detailPanel.hidden = true;
      showError(error.message || "Could not load the incident.", error.requestId);
    }
  }

  async function load() {
    clearError();
    body.textContent = "";
    var loading = document.createElement("tr");
    var loadingCell = document.createElement("td");
    loadingCell.colSpan = 8;
    loadingCell.className = "panel__hint";
    loadingCell.textContent = "Loading incidents…";
    loading.appendChild(loadingCell);
    body.appendChild(loading);

    try {
      var payload = await AIRS.request("/api/v1/incidents?" + filtersToQuery().toString());
      state.total = payload.pagination.total;
      state.pages = payload.pagination.pages;
      if (payload.data.length === 0) {
        renderEmpty("No incidents in this range.");
      } else {
        renderRows(payload.data);
      }
      renderPagination();
    } catch (error) {
      body.textContent = "";
      renderEmpty("Incidents could not be loaded.");
      showError(error.message || "Could not load incidents.", error.requestId);
      summary.textContent = "";
    }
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

  document.getElementById("refresh-incidents").addEventListener("click", load);
  document.getElementById("detail-close").addEventListener("click", function () {
    detailPanel.hidden = true;
  });

  load();
})(window);
