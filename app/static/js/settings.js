/* Settings page (`docs/13` §8): detection rules, response policy, interlock
 * switches, retention, password change, and the admin-only demo simulator and
 * demo reset. The server authorizes every simulator call again, so hiding or
 * disabling a control here is a convenience, not the security boundary.
 *
 * Administrative editors are only rendered for administrators; read-only roles
 * see the same facts without mutation controls. The server validates every
 * value again, so a forged request cannot bypass these checks.
 */
(function (global) {
  "use strict";

  var AIRS = global.AIRS;
  var pageConfig = document.getElementById("page-config");
  var readOnly = Boolean(pageConfig) && pageConfig.dataset.readOnly === "true";
  var errorHost = document.getElementById("settings-error");

  function showError(message, requestId) {
    if (!errorHost) {
      AIRS.toast(message, "error");
      return;
    }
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

  function clearError() {
    if (errorHost) {
      errorHost.hidden = true;
      errorHost.textContent = "";
    }
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined) {
      node.textContent = text;
    }
    return node;
  }

  // --- detection rules -----------------------------------------------------
  var rulesHost = document.getElementById("rules-host");
  var SEVERITIES = ["info", "low", "medium", "high", "critical"];

  function renderRule(rule) {
    var wrapper = el("div", "rule-editor");
    var header = el("div", "rule-editor__header");
    header.appendChild(el("strong", null, rule.name));
    header.appendChild(el("span", "mono panel__hint", rule.rule_key + " · v" + rule.version));
    wrapper.appendChild(header);

    var controls = el("div", "toolbar");
    var enabledLabel = el("label", "checkbox");
    var enabled = document.createElement("input");
    enabled.type = "checkbox";
    enabled.checked = rule.enabled;
    enabled.disabled = readOnly;
    enabledLabel.appendChild(enabled);
    enabledLabel.appendChild(document.createTextNode(" Enabled"));
    controls.appendChild(enabledLabel);

    var severityLabel = el("label", "field field--inline");
    severityLabel.appendChild(el("span", "field__label", "Default severity"));
    var severity = document.createElement("select");
    severity.className = "input";
    severity.disabled = readOnly;
    SEVERITIES.forEach(function (value) {
      var option = document.createElement("option");
      option.value = value;
      option.textContent = value;
      option.selected = value === rule.default_severity;
      severity.appendChild(option);
    });
    severityLabel.appendChild(severity);
    controls.appendChild(severityLabel);

    var toggle = el("button", "btn btn--ghost btn--small", "Edit configuration");
    toggle.type = "button";
    controls.appendChild(toggle);
    wrapper.appendChild(controls);

    var configField = el("label", "field field--wide");
    configField.hidden = true;
    configField.appendChild(el("span", "field__label", "Configuration (JSON)"));
    var textarea = document.createElement("textarea");
    textarea.className = "input mono";
    textarea.rows = 8;
    textarea.spellcheck = false;
    textarea.disabled = readOnly;
    textarea.value = JSON.stringify(rule.configuration, null, 2);
    configField.appendChild(textarea);

    var save = el("button", "btn btn--primary btn--small", "Save rule");
    save.type = "button";
    save.disabled = readOnly;
    var actions = el("div", "panel__actions");
    actions.appendChild(save);
    configField.appendChild(actions);
    wrapper.appendChild(configField);

    toggle.addEventListener("click", function () {
      configField.hidden = !configField.hidden;
      toggle.textContent = configField.hidden ? "Edit configuration" : "Hide configuration";
    });

    save.addEventListener("click", async function () {
      var configuration;
      try {
        configuration = JSON.parse(textarea.value);
      } catch (error) {
        AIRS.toast("The configuration must be valid JSON.", "error");
        return;
      }
      save.disabled = true;
      try {
        var payload = await AIRS.request("/api/v1/rules/" + rule.id, {
          method: "PATCH",
          body: {
            enabled: enabled.checked,
            default_severity: severity.value,
            configuration_json: configuration
          }
        });
        AIRS.toast("Rule saved as version " + payload.rule.version + ".");
        clearError();
        await loadRules();
      } catch (error) {
        showError(error.message || "The rule could not be saved.", error.requestId);
      } finally {
        save.disabled = false;
      }
    });
    return wrapper;
  }

  async function loadRules() {
    if (!rulesHost) {
      return;
    }
    try {
      var payload = await AIRS.request("/api/v1/rules");
      rulesHost.textContent = "";
      payload.data.forEach(function (rule) {
        rulesHost.appendChild(renderRule(rule));
      });
    } catch (error) {
      rulesHost.textContent = "";
      rulesHost.appendChild(el("p", "panel__hint", error.message || "Rules could not be loaded."));
    }
  }

  // --- response policy -----------------------------------------------------
  var policyHost = document.getElementById("policy-host");
  var policyEditor = document.getElementById("policy-editor");
  var policyRules = document.getElementById("policy-rules");
  var policyNote = document.getElementById("policy-note");
  var policyVersion = document.getElementById("policy-version");
  var policyHistoryHost = document.getElementById("policy-history-host");

  function renderPolicyHistory(history) {
    policyHistoryHost.textContent = "";
    if (!history.length) {
      return;
    }
    var table = el("table", "table");
    var head = document.createElement("thead");
    var headRow = document.createElement("tr");
    ["Version", "Status", "Activated", "Created"].forEach(function (label) {
      var th = document.createElement("th");
      th.scope = "col";
      th.textContent = label;
      headRow.appendChild(th);
    });
    head.appendChild(headRow);
    table.appendChild(head);

    var body = document.createElement("tbody");
    history.forEach(function (row) {
      var tr = document.createElement("tr");
      [String(row.version), row.status, row.activated_at || "—", row.created_at || "—"].forEach(
        function (value, index) {
          var td = document.createElement("td");
          td.textContent = value;
          if (index === 2 || index === 3) {
            td.className = "mono";
          }
          tr.appendChild(td);
        }
      );
      body.appendChild(tr);
    });
    table.appendChild(body);
    policyHistoryHost.appendChild(el("h4", "panel__title detail-section__title", "Version history"));
    policyHistoryHost.appendChild(table);
  }

  async function loadPolicy() {
    if (!policyHost) {
      return;
    }
    try {
      var payload = await AIRS.request("/api/v1/policies/default");
      policyHost.textContent = "";
      if (!payload.active) {
        policyHost.appendChild(el("p", "panel__hint", "No active policy is published."));
        policyEditor.hidden = true;
      } else {
        var rules = payload.active.rules || {};
        policyVersion.textContent =
          payload.active.policy_key + " · version " + payload.active.version;
        var summary = el("dl", "detail-list");
        [
          ["Name", payload.active.name],
          ["Description", payload.active.description],
          ["Action defaults", JSON.stringify(rules.action_defaults || {})],
          ["Severity overrides", JSON.stringify(rules.severity_overrides || {})],
          ["Emergency overrides", JSON.stringify(rules.emergency_overrides || {})]
        ].forEach(function (pair) {
          summary.appendChild(el("dt", null, pair[0]));
          summary.appendChild(el("dd", "mono", pair[1]));
        });
        policyHost.appendChild(summary);
        policyRules.value = JSON.stringify(rules, null, 2);
        policyEditor.hidden = false;
      }
      renderPolicyHistory(payload.history || []);
      if (readOnly) {
        policyRules.readOnly = true;
        document.getElementById("policy-publish").disabled = true;
      }
    } catch (error) {
      policyHost.textContent = "";
      policyHost.appendChild(el("p", "panel__hint", error.message || "Policy could not be loaded."));
    }
  }

  var publish = document.getElementById("policy-publish");
  if (publish) {
    publish.addEventListener("click", async function () {
      var rules;
      try {
        rules = JSON.parse(policyRules.value);
      } catch (error) {
        AIRS.toast("Policy rules must be valid JSON.", "error");
        return;
      }
      if (policyNote.value.trim().length < 3) {
        AIRS.toast("A change note of at least 3 characters is required.", "error");
        return;
      }
      publish.disabled = true;
      try {
        var payload = await AIRS.request("/api/v1/policies/default", {
          method: "PATCH",
          body: { rules_json: rules, note: policyNote.value.trim() }
        });
        AIRS.toast("Policy version " + payload.policy.version + " published.");
        policyNote.value = "";
        await loadPolicy();
      } catch (error) {
        showError(error.message || "The policy could not be published.", error.requestId);
      } finally {
        publish.disabled = false;
      }
    });
  }

  // --- safety and retention ------------------------------------------------
  var safetyForm = document.getElementById("safety-form");
  var KILL = "response.kill_switch";
  var REAL = "response.real_actions_enabled";
  var RETENTION = {
    "retention.events_days": "retention-events",
    "retention.detections_days": "retention-detections",
    "retention.incidents_days": "retention-incidents",
    "retention.response_actions_days": "retention-response-actions",
    "retention.notifications_days": "retention-notifications",
    "retention.audit_logs_days": "retention-audit"
  };

  async function loadSettings() {
    if (!safetyForm) {
      return;
    }
    if (readOnly) {
      safetyForm.querySelectorAll("input, button").forEach(function (node) {
        node.disabled = true;
      });
      return;
    }
    try {
      var payload = await AIRS.request("/api/v1/settings");
      var values = {};
      payload.data.forEach(function (row) {
        values[row.key] = row.value;
      });
      document.getElementById("setting-kill-switch").checked = Boolean(values[KILL]);
      document.getElementById("setting-real-actions").checked = Boolean(values[REAL]);
      Object.keys(RETENTION).forEach(function (key) {
        var node = document.getElementById(RETENTION[key]);
        if (node && values[key] !== undefined) {
          node.value = values[key];
        }
      });
    } catch (error) {
      showError(error.message || "Settings could not be loaded.", error.requestId);
    }
  }

  if (safetyForm) {
    safetyForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      var body = {
        "response.kill_switch": document.getElementById("setting-kill-switch").checked,
        "response.real_actions_enabled": document.getElementById("setting-real-actions").checked
      };
      Object.keys(RETENTION).forEach(function (key) {
        var node = document.getElementById(RETENTION[key]);
        if (node) {
          body[key] = Number(node.value);
        }
      });
      try {
        var payload = await AIRS.request("/api/v1/settings", {
          method: "PATCH",
          body: body
        });
        AIRS.toast(
          payload.changed.length
            ? "Saved: " + payload.changed.join(", ")
            : "No values changed."
        );
        clearError();
      } catch (error) {
        showError(error.message || "Settings could not be saved.", error.requestId);
      }
    });
  }

  // --- password change -----------------------------------------------------
  var passwordForm = document.getElementById("password-form");
  if (passwordForm) {
    passwordForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      var data = new FormData(passwordForm);
      var current = data.get("current_password");
      var next = data.get("new_password");
      if (next !== data.get("confirm_password")) {
        AIRS.toast("The new passwords do not match.", "error");
        return;
      }
      var submit = passwordForm.querySelector("button[type=submit]");
      submit.disabled = true;
      try {
        await AIRS.request("/api/v1/auth/change-password", {
          method: "POST",
          body: { current_password: current, new_password: next }
        });
        passwordForm.reset();
        AIRS.toast("Password changed. Other sessions have been signed out.");
        clearError();
      } catch (error) {
        showError(error.message || "The password could not be changed.", error.requestId);
      } finally {
        submit.disabled = false;
      }
    });
  }

  // --- demo simulator and reset -------------------------------------------
  var RESET_CONFIRMATION = "RESET_DEMO_DATA";

  function initDemoSimulator() {
    var simulatorForm = document.getElementById("simulator-form");
    if (!simulatorForm || readOnly) {
      return;
    }
    var scenarioSelect = document.getElementById("sim-scenario");
    var countInput = document.getElementById("sim-count");
    var seedInput = document.getElementById("sim-seed");
    var resultHost = document.getElementById("simulator-result");

    function syncDefaultCount() {
      var option = scenarioSelect.options[scenarioSelect.selectedIndex];
      if (option && option.dataset.eventCount) {
        countInput.value = option.dataset.eventCount;
      }
    }

    scenarioSelect.addEventListener("change", syncDefaultCount);
    simulatorForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      var submit = simulatorForm.querySelector("button[type=submit]");
      submit.disabled = true;
      try {
        var payload = await AIRS.request("/api/v1/simulator/run", {
          method: "POST",
          body: {
            scenario: scenarioSelect.value,
            count: Number(countInput.value),
            seed: Number(seedInput.value)
          }
        });
        resultHost.hidden = false;
        resultHost.textContent =
          "Synthetic run complete: " + payload.events_created + " event(s) created, " +
          payload.duplicates + " duplicate(s), " + payload.detections_created +
          " detection(s), " + payload.incidents_touched + " incident(s) touched.";
        AIRS.toast("Synthetic demo events generated.");
        clearError();
      } catch (error) {
        showError(error.message || "The scenario could not be run.", error.requestId);
      } finally {
        submit.disabled = false;
      }
    });
  }

  function initDemoReset() {
    var resetForm = document.getElementById("demo-reset-form");
    if (!resetForm || readOnly) {
      return;
    }
    var confirmInput = document.getElementById("demo-reset-confirm");
    var resetSubmit = document.getElementById("demo-reset-submit");
    var resultHost = document.getElementById("demo-reset-result");

    function syncSubmit() {
      resetSubmit.disabled = confirmInput.value.trim() !== RESET_CONFIRMATION;
    }

    confirmInput.addEventListener("input", syncSubmit);
    resetForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      if (confirmInput.value.trim() !== RESET_CONFIRMATION) {
        AIRS.toast("Type " + RESET_CONFIRMATION + " to confirm the reset.", "error");
        return;
      }
      resetSubmit.disabled = true;
      try {
        var payload = await AIRS.request("/api/v1/simulator/reset", {
          method: "POST",
          body: { confirm: RESET_CONFIRMATION }
        });
        var deleted = payload.deleted || {};
        resultHost.hidden = false;
        resultHost.textContent =
          "Removed " + (deleted.security_events || 0) + " synthetic event(s), " +
          (deleted.detections || 0) + " detection(s), " + (deleted.incidents || 0) +
          " incident(s) and " + (deleted.response_actions || 0) + " response action(s); " +
          (payload.skipped_mixed_incidents || 0) + " mixed incident(s) were kept.";
        confirmInput.value = "";
        AIRS.toast("Synthetic demo data removed.");
        clearError();
      } catch (error) {
        showError(error.message || "The demo data could not be reset.", error.requestId);
      } finally {
        syncSubmit();
      }
    });
  }

  initDemoSimulator();
  initDemoReset();

  loadRules();
  loadPolicy();
  loadSettings();
})(window);
