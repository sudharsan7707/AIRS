/* Response Center (`docs/13` §4, `docs/08`).
 *
 * Reads persisted actions and their policy rationale, shows the dry-run
 * result honestly, and exposes approve/reject/cancel only where the API would
 * allow it. Nothing here fabricates an execution: a succeeded action always
 * displays its "no system change" result.
 */
(function (global) {
  "use strict";

  var AIRS = global.AIRS;
  var body = document.getElementById("responses-body");
  if (!body) {
    return;
  }

  var pageConfig = document.getElementById("page-config");
  var UI = {
    canApprove: Boolean(pageConfig) && pageConfig.dataset.canApprove === "true",
    canCancel: Boolean(pageConfig) && pageConfig.dataset.canCancel === "true",
    canPropose: Boolean(pageConfig) && pageConfig.dataset.canPropose === "true"
  };
  var filters = document.getElementById("response-filters");
  var errorHost = document.getElementById("response-error");
  var summary = document.getElementById("responses-summary");
  var prevButton = document.getElementById("responses-prev");
  var nextButton = document.getElementById("responses-next");
  var detailPanel = document.getElementById("response-detail");
  var detailBody = document.getElementById("response-detail-body");
  var detailTitle = document.getElementById("response-detail-title");
  var killBanner = document.getElementById("kill-switch-banner");
  var state = { page: 1, perPage: 25, total: 0, pages: 0, selected: null, meta: {} };
  var ACTION_HINTS = {
    "alert.create": '{"title": "Review required", "message": "Describe the alert.", "severity": "high"}',
    "incident.mark": '{"status": "investigating", "reason": "Triaged by the on-call analyst."}',
    "denylist.add_ip": '{"ip": "203.0.113.9", "duration_seconds": 600, "reason": "Contain the source host."}',
    "containment.simulate": '{"target_ip": "203.0.113.9", "method": "dry_run", "reason": "Validate containment."}'
  };
  /* Plain-language effect shown in the approval confirmation. The installed
   * adapter remains authoritative; this text never promises a system change. */
  var ACTION_EFFECTS = {
    "alert.create": "Creates an in-app notification for the action's audience. No host or firewall state changes.",
    "incident.mark": "Updates this incident's own status and writes an audit entry. No host or firewall state changes.",
    "denylist.add_ip":
      "The dry-run adapter only simulates adding the address to the local denylist; no rule is installed.",
    "containment.simulate":
      "Runs a containment simulation only; containment can never execute against a host."
  };

  function policyDetails(action) {
    var rationale = action.policy_rationale || {};
    var key = rationale.policy_key || "no active policy row";
    var version =
      action.policy_version !== null && action.policy_version !== undefined
        ? "version " + action.policy_version
        : "no policy version";
    return {
      key: key,
      version: version,
      decision: action.policy_decision || rationale.decision || "unknown",
      matched: rationale.matched || "unknown"
    };
  }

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

  function textCell(text, className) {
    var td = document.createElement("td");
    td.textContent = text === null || text === undefined || text === "" ? "—" : text;
    if (className) {
      td.className = className;
    }
    return td;
  }

  function statusBadge(status) {
    var node = document.createElement("span");
    node.className = "badge badge--incident-status";
    node.dataset.status = String(status).toLowerCase();
    node.textContent = String(status).replace(/_/g, " ");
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

  function queryParams() {
    var params = new URLSearchParams();
    params.set("page", String(state.page));
    params.set("per_page", String(state.perPage));
    ["status", "mode", "action_type"].forEach(function (name) {
      var value = filters.elements[name].value;
      if (value) {
        params.set(name, value);
      }
    });
    return params;
  }

  function renderRows(actions) {
    body.textContent = "";
    if (!actions.length) {
      var row = document.createElement("tr");
      var td = document.createElement("td");
      td.colSpan = 8;
      var empty = document.createElement("p");
      empty.className = "empty-state__title";
      empty.textContent = "No response actions match these filters.";
      td.appendChild(empty);
      row.appendChild(td);
      body.appendChild(row);
      return;
    }

    actions.forEach(function (action) {
      var row = document.createElement("tr");
      row.dataset.responseId = String(action.id);
      if (state.selected === action.id) {
        row.classList.add("is-selected");
      }
      row.appendChild(textCell("#" + action.id, "mono"));
      row.appendChild(
        textCell(
          "#" + action.incident_id + (action.incident_title ? " · " + action.incident_title : "")
        )
      );
      row.appendChild(textCell(action.action_type, "mono"));
      row.appendChild(textCell(action.mode));
      row.appendChild(textCell(action.policy_version ? "v" + action.policy_version : "—"));
      var statusCell = document.createElement("td");
      statusCell.appendChild(statusBadge(action.status));
      row.appendChild(statusCell);
      row.appendChild(
        textCell(action.requested_by ? action.requested_by.username || "user" : "system")
      );
      row.appendChild(textCell(formatTimestamp(action.created_at)));
      row.addEventListener("click", function () {
        state.selected = action.id;
        body.querySelectorAll("tr.is-selected").forEach(function (node) {
          node.classList.remove("is-selected");
        });
        row.classList.add("is-selected");
        loadDetail(action.id);
      });
      body.appendChild(row);
    });
  }

  function renderPagination() {
    var from = state.total === 0 ? 0 : (state.page - 1) * state.perPage + 1;
    var to = Math.min(state.page * state.perPage, state.total);
    summary.textContent = state.total + " action(s) · showing " + from + "–" + to;
    prevButton.disabled = state.page <= 1;
    nextButton.disabled = state.page >= Math.max(state.pages, 1);
  }

  function applyMeta(meta) {
    state.meta = meta || {};
    killBanner.hidden = !state.meta.kill_switch;
  }

  async function load() {
    clearError();
    body.textContent = "";
    var loading = document.createElement("tr");
    var cellNode = document.createElement("td");
    cellNode.colSpan = 8;
    cellNode.className = "panel__hint";
    cellNode.textContent = "Loading response actions…";
    loading.appendChild(cellNode);
    body.appendChild(loading);
    try {
      var payload = await AIRS.request("/api/v1/responses?" + queryParams().toString());
      state.total = payload.pagination.total;
      state.pages = payload.pagination.pages;
      applyMeta(payload.meta);
      renderRows(payload.data);
      renderPagination();
    } catch (error) {
      body.textContent = "";
      showError(error.message || "The action queue could not be loaded.", error.requestId);
    }
  }

  function section(title) {
    var heading = document.createElement("h4");
    heading.className = "panel__title detail-section__title";
    heading.textContent = title;
    return heading;
  }

  function detailRow(container, label, value) {
    var key = document.createElement("dt");
    key.textContent = label;
    var val = document.createElement("dd");
    val.textContent = value === null || value === undefined || value === "" ? "—" : value;
    container.appendChild(key);
    container.appendChild(val);
  }

  function renderResult(action) {
    var result = action.result;
    if (!result) {
      var pending = document.createElement("p");
      pending.className = "panel__hint";
      pending.textContent = "No execution result yet.";
      return pending;
    }
    var box = document.createElement("div");
    box.className = "evidence-card";
    var title = document.createElement("p");
    title.className = "evidence-card__reason";
    title.textContent = result.summary || "No summary recorded.";
    box.appendChild(title);
    var pre = document.createElement("pre");
    pre.className = "code-block mono";
    pre.textContent = JSON.stringify(result, null, 2);
    box.appendChild(pre);
    return box;
  }

  function confirmBlock(action, onConfirm) {
    var wrapper = document.createElement("div");
    wrapper.className = "banner banner--warning";
    var text = document.createElement("p");
    text.textContent =
      "Approve " + action.action_type + " for incident #" + action.incident_id +
      (action.parameters && (action.parameters.ip || action.parameters.target_ip)
        ? " targeting " + (action.parameters.ip || action.parameters.target_ip)
        : "") + "?";
    wrapper.appendChild(text);

    var policy = policyDetails(action);
    var policyText = document.createElement("p");
    policyText.className = "panel__hint";
    policyText.textContent =
      "Policy: " + policy.key + " · " + policy.version + " · decision " + policy.decision +
      " (matched " + policy.matched + ").";
    wrapper.appendChild(policyText);

    var effect = document.createElement("p");
    effect.className = "panel__hint";
    effect.textContent =
      "Expected effect: " +
      (ACTION_EFFECTS[action.action_type] ||
        "No documented effect; review the parameters before approving.");
    wrapper.appendChild(effect);

    var mode = document.createElement("p");
    mode.className = "panel__hint";
    var isDryRun = action.mode === "dry_run" || policy.decision === "dry_run";
    mode.textContent = isDryRun
      ? "Dry run — approving records a simulated result and changes nothing on the system."
      : "Approval required — this action does not run until you confirm, and the installed adapter is dry-run only, so no system state changes.";
    wrapper.appendChild(mode);

    var note = document.createElement("input");
    note.type = "text";
    note.className = "input";
    note.placeholder = "Approval note (optional, audited)";
    note.maxLength = 500;
    wrapper.appendChild(note);

    var confirm = document.createElement("button");
    confirm.type = "button";
    confirm.className = "btn btn--primary btn--small";
    confirm.textContent = "Confirm approval";
    confirm.addEventListener("click", function () {
      confirm.disabled = true;
      onConfirm(note.value);
    });
    wrapper.appendChild(confirm);
    return wrapper;
  }

  async function decide(action, path, payload, successMessage) {
    try {
      var bodyPayload = payload || {};
      await AIRS.request("/api/v1/responses/" + action.id + "/" + path, {
        method: "POST",
        body: bodyPayload
      });
      AIRS.toast(successMessage);
      detailPanel.hidden = true;
      state.selected = null;
      await load();
    } catch (error) {
      showError(error.message || "The action could not be processed.", error.requestId);
      if (error.code === "KILL_SWITCH_ACTIVE") {
        killBanner.hidden = false;
      }
    }
  }

  function renderActionsFor(action) {
    var host = document.createElement("div");
    host.className = "panel__actions";
    var killSwitch = Boolean(state.meta.kill_switch);
    var cancellable = ["proposed", "pending_approval", "approved", "queued"].indexOf(action.status) >= 0;

    if (action.status === "pending_approval" && UI.canApprove && !killSwitch) {
      var approveButton = document.createElement("button");
      approveButton.type = "button";
      approveButton.className = "btn btn--primary btn--small";
      approveButton.textContent = "Approve…";
      approveButton.addEventListener("click", function () {
        var confirmation = confirmBlock(action, function (note) {
          decide(action, "approve", { note: note || null }, "Approval recorded.");
        });
        host.appendChild(confirmation);
        approveButton.disabled = true;
      });
      host.appendChild(approveButton);

      var reason = document.createElement("input");
      reason.type = "text";
      reason.className = "input";
      reason.placeholder = "Rejection reason (3–500 characters)";
      reason.maxLength = 500;
      host.appendChild(reason);

      var rejectButton = document.createElement("button");
      rejectButton.type = "button";
      rejectButton.className = "btn btn--secondary btn--small";
      rejectButton.textContent = "Reject";
      rejectButton.addEventListener("click", function () {
        if (reason.value.trim().length < 3) {
          AIRS.toast("A rejection reason of at least 3 characters is required.", "error");
          return;
        }
        decide(action, "reject", { reason: reason.value.trim() }, "Action rejected.");
      });
      host.appendChild(rejectButton);
    }

    if (action.status === "pending_approval" && killSwitch) {
      var blocked = document.createElement("p");
      blocked.className = "panel__hint";
      blocked.textContent = "Approvals are blocked while the kill switch is active.";
      host.appendChild(blocked);
    }

    if (cancellable && UI.canCancel) {
      var cancel = document.createElement("button");
      cancel.type = "button";
      cancel.className = "btn btn--ghost btn--small";
      cancel.textContent = "Cancel action";
      cancel.addEventListener("click", function () {
        decide(action, "cancel", {}, "Action cancelled.");
      });
      host.appendChild(cancel);
    }
    return host;
  }

  function loadDetail(actionId) {
    detailPanel.hidden = false;
    detailBody.textContent = "Loading action…";
    AIRS.request("/api/v1/responses/" + actionId)
      .then(function (payload) {
        var action = payload.response;
        detailTitle.textContent = "Action #" + action.id + " · " + action.action_type;
        detailBody.textContent = "";

        var meta = document.createElement("dl");
        meta.className = "detail-list";
        detailRow(meta, "Incident", "#" + action.incident_id + " " + (action.incident_title || ""));
        detailRow(meta, "Status", action.status);
        detailRow(meta, "Mode", action.mode);
        detailRow(meta, "Policy decision", action.policy_decision);
        var policy = policyDetails(action);
        detailRow(meta, "Policy", policy.key + " · " + policy.version);
        detailRow(meta, "Requested by", action.requested_by ? action.requested_by.username : "system");
        detailRow(meta, "Approved by", action.approved_by ? action.approved_by.username : "—");
        detailRow(meta, "Requested at", formatTimestamp(action.created_at));
        detailRow(meta, "Approved at", formatTimestamp(action.approved_at));
        detailRow(meta, "Started at", formatTimestamp(action.started_at));
        detailRow(meta, "Completed at", formatTimestamp(action.completed_at));
        detailRow(meta, "Error category", action.error_category);
        detailRow(meta, "Note", action.note);
        detailBody.appendChild(meta);

        detailBody.appendChild(section("Policy rationale"));
        var rationale = document.createElement("pre");
        rationale.className = "code-block mono";
        rationale.textContent = JSON.stringify(action.policy_rationale || {}, null, 2);
        detailBody.appendChild(rationale);

        detailBody.appendChild(section("Parameters"));
        var parameters = document.createElement("pre");
        parameters.className = "code-block mono";
        parameters.textContent = JSON.stringify(action.parameters || {}, null, 2);
        detailBody.appendChild(parameters);

        detailBody.appendChild(section("Result"));
        detailBody.appendChild(renderResult(action));

        detailBody.appendChild(section("Decision"));
        detailBody.appendChild(renderActionsFor(action));
      })
      .catch(function (error) {
        detailBody.textContent = error.message || "The action could not be loaded.";
      });
  }

  var proposalForm = document.getElementById("proposal-form");
  var proposalHint = document.getElementById("proposal-hint");
  var proposalType = document.getElementById("proposal-action-type");
  var proposalParameters = document.getElementById("proposal-parameters");

  function syncProposalHint() {
    if (!proposalType || !proposalParameters) {
      return;
    }
    var hint = ACTION_HINTS[proposalType.value] || "{}";
    proposalParameters.placeholder = hint;
    if (proposalHint) {
      proposalHint.textContent =
        proposalType.value === "containment.simulate"
          ? "Containment is permanently dry-run; method must be dry_run."
          : "Parameters are validated against the action's schema; unknown keys are rejected.";
    }
  }

  if (proposalType) {
    proposalType.addEventListener("change", syncProposalHint);
    syncProposalHint();
  }

  if (proposalForm) {
    var incidentParam = new URLSearchParams(global.location.search).get("incident");
    if (incidentParam) {
      proposalForm.elements.incident_id.value = incidentParam;
    }
    proposalForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      var raw = proposalParameters.value.trim() || "{}";
      var parameters;
      try {
        parameters = JSON.parse(raw);
      } catch (error) {
        AIRS.toast("Parameters must be valid JSON.", "error");
        return;
      }
      var submit = proposalForm.querySelector("button[type=submit]");
      submit.disabled = true;
      try {
        var payload = await AIRS.request(
          "/api/v1/incidents/" + proposalForm.elements.incident_id.value + "/responses",
          {
            method: "POST",
            body: {
              action_type: proposalType.value,
              parameters: parameters,
              note: proposalForm.elements.note.value.trim() || null
            }
          }
        );
        AIRS.toast("Action " + payload.response.status + " (" + payload.response.policy_decision + ").");
        proposalForm.reset();
        syncProposalHint();
        state.page = 1;
        await load();
      } catch (error) {
        showError(error.message || "The proposal was refused.", error.requestId);
      } finally {
        submit.disabled = false;
      }
    });
  }

  if (filters) {
    filters.addEventListener("submit", function (event) {
      event.preventDefault();
      state.page = 1;
      load();
    });
  }
  document.getElementById("refresh-responses").addEventListener("click", load);
  document.getElementById("response-detail-close").addEventListener("click", function () {
    detailPanel.hidden = true;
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

  load();
})(window);
