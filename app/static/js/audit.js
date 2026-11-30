/* Audit Logs (`docs/13` §6). Read-only: no mutation control exists on this page,
 * matching the append-only server contract.
 */
(function (global) {
  "use strict";

  var AIRS = global.AIRS;
  var body = document.getElementById("audit-body");
  if (!body) {
    return;
  }

  var form = document.getElementById("audit-filters");
  var errorHost = document.getElementById("audit-error");
  var summary = document.getElementById("audit-summary");
  var prev = document.getElementById("audit-prev");
  var next = document.getElementById("audit-next");
  var state = { page: 1, pages: 0, total: 0, perPage: 25 };

  function cell(text, className) {
    var td = document.createElement("td");
    td.textContent = text === null || text === undefined || text === "" ? "—" : text;
    if (className) {
      td.className = className;
    }
    return td;
  }

  function formatTimestamp(value) {
    if (!value) {
      return "—";
    }
    var date = new Date(value);
    return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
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
    errorHost.appendChild(box);
  }

  function params() {
    var query = new URLSearchParams();
    query.set("page", String(state.page));
    query.set("per_page", String(state.perPage));
    ["action", "entity_type", "outcome", "from", "to"].forEach(function (name) {
      var value = form.elements[name].value;
      if (!value) {
        return;
      }
      if (name === "from" || name === "to") {
        value = new Date(value).toISOString();
      }
      query.set(name, value);
    });
    return query;
  }

  function hasActiveFilters() {
    return ["action", "entity_type", "outcome", "from", "to"].some(function (name) {
      return Boolean(form.elements[name].value);
    });
  }

  function render(entries) {
    body.textContent = "";
    if (!entries.length) {
      var row = document.createElement("tr");
      var td = document.createElement("td");
      td.colSpan = 7;
      td.className = "panel__hint";
      td.textContent = hasActiveFilters()
        ? "No audit entries match these filters."
        : "No audit entries have been recorded yet.";
      row.appendChild(td);
      body.appendChild(row);
      return;
    }

    entries.forEach(function (entry) {
      var row = document.createElement("tr");
      row.appendChild(cell(formatTimestamp(entry.created_at), "mono"));
      row.appendChild(
        cell(entry.actor ? entry.actor.username + " (" + entry.actor.role + ")" : "system")
      );
      row.appendChild(cell(entry.action, "mono"));
      row.appendChild(
        cell(entry.entity_type + (entry.entity_id ? " #" + entry.entity_id : ""))
      );
      var outcome = document.createElement("td");
      var badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = entry.outcome;
      outcome.appendChild(badge);
      row.appendChild(outcome);

      var details = document.createElement("td");
      var code = document.createElement("code");
      code.className = "audit-details mono";
      code.textContent = JSON.stringify(entry.details || {});
      code.title = code.textContent;
      details.appendChild(code);
      row.appendChild(details);

      row.appendChild(cell(entry.request_id, "mono"));
      body.appendChild(row);
    });
  }

  async function load() {
    body.textContent = "";
    var loading = document.createElement("tr");
    var td = document.createElement("td");
    td.colSpan = 7;
    td.className = "panel__hint";
    td.textContent = "Loading the audit trail…";
    loading.appendChild(td);
    body.appendChild(loading);
    errorHost.hidden = true;
    try {
      var payload = await AIRS.request("/api/v1/audit-logs?" + params().toString());
      state.total = payload.pagination.total;
      state.pages = payload.pagination.pages;
      summary.textContent = payload.pagination.total + " entr(y/ies)";
      render(payload.data);
      prev.disabled = state.page <= 1;
      next.disabled = state.page >= Math.max(state.pages, 1);
    } catch (error) {
      body.textContent = "";
      showError(error.message || "The audit trail could not be loaded.", error.requestId);
    }
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    state.page = 1;
    load();
  });
  prev.addEventListener("click", function () {
    if (state.page > 1) {
      state.page -= 1;
      load();
    }
  });
  next.addEventListener("click", function () {
    if (state.page < state.pages) {
      state.page += 1;
      load();
    }
  });

  load();
})(window);
