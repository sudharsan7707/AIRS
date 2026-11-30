/* Data Sources page (`docs/13` §7).
 *
 * Lists real sources from /api/v1/sources. A token is displayed only in the
 * response that issues it, and never re-requested afterwards: the API has no
 * endpoint that returns an existing token.
 */
(function (global) {
  "use strict";

  var AIRS = global.AIRS;
  var body = document.getElementById("sources-body");
  if (!body) {
    return;
  }

  var form = document.getElementById("source-form");
  var canManage = Boolean(form);
  var errorHost = document.getElementById("sources-error");
  var countLabel = document.getElementById("sources-count");
  var modal = document.getElementById("token-modal");
  var tokenValue = document.getElementById("token-value");
  var healthSummary = document.getElementById("source-health-summary");

  var HEALTH_LABELS = {
    healthy: "Healthy",
    stale: "Stale",
    never_seen: "Never seen",
    paused: "Paused",
    disabled: "Disabled",
    error: "Error",
    unavailable: "Unavailable"
  };

  var HEALTH_ORDER = [
    "healthy",
    "stale",
    "never_seen",
    "paused",
    "disabled",
    "error",
    "unavailable"
  ];

  function formatTimestamp(value) {
    if (!value) {
      return "Never";
    }
    var date = new Date(value);
    if (Number.isNaN(date.getTime())) {
      return "Unknown";
    }
    return date.toLocaleString(undefined, { timeZoneName: "short" });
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

  function showToken(token) {
    tokenValue.textContent = token;
    modal.hidden = false;
  }

  function cell(text, className) {
    var td = document.createElement("td");
    td.textContent = text === null || text === undefined || text === "" ? "—" : text;
    if (className) {
      td.className = className;
    }
    return td;
  }

  function statusCell(status) {
    var td = document.createElement("td");
    var badge = document.createElement("span");
    badge.className = "badge badge--status";
    badge.dataset.status = status;
    badge.textContent = status;
    td.appendChild(badge);
    return td;
  }

  function healthLabel(health) {
    return HEALTH_LABELS[health] || health;
  }

  function healthCell(source) {
    var td = document.createElement("td");
    var badge = document.createElement("span");
    badge.className = "badge badge--health";
    badge.dataset.health = source.health || "unavailable";
    badge.textContent = healthLabel(source.health);
    td.appendChild(badge);
    if (source.health && source.health !== "healthy" && source.health_reason) {
      var reason = document.createElement("span");
      reason.className = "health-reason";
      reason.textContent = source.health_reason;
      td.appendChild(reason);
    }
    return td;
  }

  function renderHealthSummary(counts) {
    if (!healthSummary) {
      return;
    }
    healthSummary.textContent = "";
    if (!counts) {
      healthSummary.hidden = true;
      return;
    }

    var present = HEALTH_ORDER.filter(function (state) {
      return counts[state] > 0;
    });
    if (present.length === 0) {
      healthSummary.hidden = true;
      return;
    }

    var label = document.createElement("span");
    label.className = "health-summary__label";
    label.textContent = "Health";
    healthSummary.appendChild(label);

    present.forEach(function (state) {
      var item = document.createElement("span");
      item.className = "health-summary__item";
      var count = document.createElement("strong");
      count.className = "health-summary__count";
      count.textContent = String(counts[state]);
      item.appendChild(count);
      item.appendChild(document.createTextNode(" " + healthLabel(state).toLowerCase()));
      healthSummary.appendChild(item);
    });
    healthSummary.hidden = false;
  }

  function actionCell(source) {
    var td = document.createElement("td");
    if (!canManage) {
      return td;
    }

    var rotate = document.createElement("button");
    rotate.type = "button";
    rotate.className = "btn btn--secondary btn--small";
    rotate.textContent = "Rotate token";
    rotate.addEventListener("click", function () {
      rotate.disabled = true;
      AIRS.request("/api/v1/sources/" + source.id + "/token/rotate", { method: "POST" })
        .then(function (payload) {
          showToken(payload.token);
          load();
        })
        .catch(function (error) {
          showError(error.message || "Could not rotate the token.", error.requestId);
        })
        .finally(function () {
          rotate.disabled = false;
        });
    });
    td.appendChild(rotate);

    if (source.has_token) {
      var revoke = document.createElement("button");
      revoke.type = "button";
      revoke.className = "btn btn--ghost btn--small";
      revoke.textContent = "Revoke";
      revoke.addEventListener("click", function () {
        if (!global.confirm("Revoke the token for " + source.name + "? Ingestion stops immediately.")) {
          return;
        }
        AIRS.request("/api/v1/sources/" + source.id + "/token", { method: "DELETE" })
          .then(function () {
            AIRS.toast("Token revoked for " + source.name + ".");
            load();
          })
          .catch(function (error) {
            showError(error.message || "Could not revoke the token.", error.requestId);
          });
      });
      td.appendChild(revoke);
    }
    return td;
  }

  function renderRows(sources) {
    body.textContent = "";
    if (sources.length === 0) {
      var row = document.createElement("tr");
      var td = document.createElement("td");
      td.colSpan = canManage ? 9 : 8;
      var title = document.createElement("p");
      title.className = "empty-state__title";
      title.textContent = "No data sources configured";
      var text = document.createElement("p");
      text.className = "empty-state__text";
      text.textContent = canManage
        ? "Register a source above to issue its collector token."
        : "No collector is registered with this installation.";
      td.appendChild(title);
      td.appendChild(text);
      row.appendChild(td);
      body.appendChild(row);
      return;
    }

    sources.forEach(function (source) {
      var row = document.createElement("tr");
      row.appendChild(cell(source.name));
      row.appendChild(cell(source.source_type));
      row.appendChild(cell(source.mode));
      row.appendChild(statusCell(source.status));
      row.appendChild(healthCell(source));
      row.appendChild(cell(formatTimestamp(source.last_seen_at)));
      row.appendChild(cell(String(source.event_count)));
      row.appendChild(
        cell(source.has_token ? source.token_prefix + "…" : "No token", "mono")
      );
      if (canManage) {
        row.appendChild(actionCell(source));
      }
      body.appendChild(row);
    });
  }

  async function load() {
    clearError();
    try {
      var results = await Promise.all([
        AIRS.request("/api/v1/sources"),
        AIRS.request("/api/v1/dashboard/source-health")
      ]);
      renderRows(results[0].data);
      renderHealthSummary(results[1].counts);
      countLabel.textContent = results[0].data.length + " source(s)";
    } catch (error) {
      body.textContent = "";
      renderHealthSummary(null);
      showError(error.message || "Could not load sources.", error.requestId);
      countLabel.textContent = "";
    }
  }

  if (form) {
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var submit = form.querySelector('button[type="submit"]');
      submit.disabled = true;
      AIRS.request("/api/v1/sources", {
        method: "POST",
        body: {
          name: form.elements.name.value.trim(),
          source_type: form.elements.source_type.value,
          mode: form.elements.mode.value
        }
      })
        .then(function (payload) {
          form.reset();
          showToken(payload.token);
          load();
        })
        .catch(function (error) {
          var detail = (error.details && error.details[0] && error.details[0].reason) || error.message;
          showError(detail || "Could not create the source.", error.requestId);
        })
        .finally(function () {
          submit.disabled = false;
        });
    });
  }

  document.getElementById("close-token").addEventListener("click", function () {
    tokenValue.textContent = "";
    modal.hidden = true;
  });

  document.getElementById("copy-token").addEventListener("click", function () {
    if (!global.navigator.clipboard) {
      AIRS.toast("Copy is unavailable in this browser; select the token manually.", "error");
      return;
    }
    global.navigator.clipboard.writeText(tokenValue.textContent).then(
      function () {
        AIRS.toast("Token copied.");
      },
      function () {
        AIRS.toast("Copy failed; select the token manually.", "error");
      }
    );
  });

  load();
})(window);
