/* Analytics page (`docs/13` §5, `docs/03` §6).
 *
 * Four read-only panels, each fed by one existing endpoint and refreshed by the
 * single range selector. A chart is never the only copy of a value: every panel
 * also renders a collapsible data table built from the same model, so the page
 * keeps working without canvas, without colour, and when Chart.js fails to load.
 * Failed panels fail alone; a stale response for an older range is discarded.
 */
(function (global) {
  "use strict";

  var AIRS = global.AIRS;
  var root = document.getElementById("analytics-root");
  if (!root || !AIRS || !AIRS.analytics) {
    return;
  }

  var mapping = AIRS.analytics;
  var rangeSelect = document.getElementById("analytics-range");
  var rangeNote = document.getElementById("analytics-range-note");
  var chartBanner = document.getElementById("chart-unavailable");

  var RULE_LIMIT = 10;
  var charts = {};
  var generation = 0;

  function chartsAvailable() {
    return typeof global.Chart === "function";
  }

  function token(name, fallback) {
    var styles = global.getComputedStyle(document.documentElement);
    var value = styles.getPropertyValue(name);
    value = value ? value.trim() : "";
    return value || fallback;
  }

  function palette() {
    return {
      text: token("--text-muted", "#94a5b8"),
      grid: token("--border", "#24303d"),
      accent: token("--accent", "#3b82f6"),
      low: token("--low", "#38bdf8")
    };
  }

  function destroyChart(key) {
    if (charts[key]) {
      charts[key].destroy();
      delete charts[key];
    }
  }

  function refs(key) {
    return {
      frame: document.getElementById(key + "-frame"),
      canvas: document.getElementById(key + "-canvas"),
      empty: document.getElementById(key + "-empty"),
      error: document.getElementById(key + "-error"),
      data: document.getElementById(key + "-data"),
      table: document.getElementById(key + "-table"),
      hint: document.getElementById(key + "-hint")
    };
  }

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function paragraph(text, className) {
    var node = document.createElement("p");
    node.className = className;
    node.textContent = text;
    return node;
  }

  function beginPanel(key) {
    var node = refs(key);
    destroyChart(key);
    node.empty.hidden = true;
    node.error.hidden = true;
    node.data.hidden = true;
    if (node.frame) {
      node.frame.hidden = !chartsAvailable();
    }
    node.hint.textContent = "Loading…";
  }

  function showEmpty(key, title, text) {
    var node = refs(key);
    destroyChart(key);
    if (node.frame) {
      node.frame.hidden = true;
    }
    node.error.hidden = true;
    node.data.hidden = true;
    node.empty.hidden = false;
    clear(node.empty);
    var box = document.createElement("div");
    box.className = "empty-state";
    box.setAttribute("role", "status");
    box.appendChild(paragraph(title, "empty-state__title"));
    box.appendChild(paragraph(text, "empty-state__text"));
    node.empty.appendChild(box);
  }

  function showError(key, error, retry) {
    var node = refs(key);
    destroyChart(key);
    if (node.frame) {
      node.frame.hidden = true;
    }
    node.empty.hidden = true;
    node.data.hidden = true;
    node.hint.textContent = "Unavailable";
    node.error.hidden = false;
    clear(node.error);

    var box = document.createElement("div");
    box.className = "error-state";
    box.setAttribute("role", "alert");
    box.appendChild(
      paragraph(error && error.message ? error.message : "The panel could not be loaded.", "error-state__title")
    );
    if (error && error.requestId) {
      box.appendChild(paragraph("Request ID: " + error.requestId, "error-state__meta"));
    }
    var button = document.createElement("button");
    button.type = "button";
    button.className = "btn btn--secondary btn--small";
    button.textContent = "Retry";
    button.addEventListener("click", retry);
    box.appendChild(button);
    node.error.appendChild(box);
  }

  /* --- data tables --------------------------------------------------------- */

  function appendTable(container, caption, headers, rows) {
    var table = document.createElement("table");
    table.className = "table table--compact";
    var cap = document.createElement("caption");
    cap.textContent = caption;
    table.appendChild(cap);

    var head = document.createElement("thead");
    var headRow = document.createElement("tr");
    headers.forEach(function (header) {
      var cell = document.createElement("th");
      cell.scope = "col";
      if (header.numeric) {
        cell.className = "numeric";
      }
      cell.textContent = header.label;
      headRow.appendChild(cell);
    });
    head.appendChild(headRow);
    table.appendChild(head);

    var body = document.createElement("tbody");
    rows.forEach(function (values) {
      var row = document.createElement("tr");
      values.forEach(function (value, index) {
        var cell = document.createElement("td");
        if (headers[index] && headers[index].numeric) {
          cell.className = "numeric";
        }
        cell.textContent = value === null || value === undefined ? "—" : String(value);
        row.appendChild(cell);
      });
      body.appendChild(row);
    });
    table.appendChild(body);
    container.appendChild(table);
  }

  function fillTable(key, caption, headers, rows) {
    var node = refs(key);
    clear(node.table);
    appendTable(node.table, caption, headers, rows);
    node.data.hidden = false;
  }

  /* --- charts -------------------------------------------------------------- */

  function baseOptions(options) {
    options = options || {};
    var horizontal = Boolean(options.horizontal);
    var colors = palette();
    var settings = {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      interaction: { mode: "index", intersect: false },
      plugins: {
        legend: {
          display: options.legend !== false,
          position: "bottom",
          labels: { color: colors.text, boxWidth: 10, boxHeight: 10, usePointStyle: true }
        }
      },
      scales: {}
    };

    var valueAxis = {
      beginAtZero: true,
      ticks: { color: colors.text, precision: 0 },
      grid: { color: colors.grid }
    };
    var categoryAxis = {
      ticks: { color: colors.text, autoSkip: false },
      grid: { display: false }
    };

    if (horizontal) {
      settings.indexAxis = "y";
      settings.scales.x = valueAxis;
      settings.scales.y = categoryAxis;
    } else {
      settings.scales.x = {
        ticks: { color: colors.text, autoSkip: true, maxRotation: 0 },
        grid: { display: false }
      };
      settings.scales.y = valueAxis;
    }
    return settings;
  }

  function drawChart(key, config) {
    if (!chartsAvailable()) {
      return;
    }
    var node = refs(key);
    node.canvas.setAttribute("aria-label", config.ariaLabel);
    node.frame.hidden = false;
    destroyChart(key);
    charts[key] = new global.Chart(node.canvas.getContext("2d"), config.chart);
  }

  function drawTrends(key, model) {
    var colors = palette();
    drawChart(key, {
      ariaLabel: model.ariaLabel,
      chart: {
        type: "line",
        data: {
          labels: model.labels,
          datasets: [
            {
              label: "Events",
              data: model.events,
              borderColor: colors.low,
              backgroundColor: "rgba(56, 189, 248, 0.12)",
              borderWidth: 2,
              pointRadius: 2,
              pointHoverRadius: 3,
              fill: false
            },
            {
              label: "Incidents",
              data: model.incidents,
              borderColor: colors.accent,
              backgroundColor: "rgba(59, 130, 246, 0.12)",
              borderWidth: 2,
              pointRadius: 2,
              pointHoverRadius: 3,
              fill: false
            }
          ]
        },
        options: baseOptions({ legend: true })
      }
    });
  }

  function drawBars(key, model, options) {
    var colors = palette();
    drawChart(key, {
      ariaLabel: model.ariaLabel,
      chart: {
        type: "bar",
        data: {
          labels: model.labels,
          datasets: [
            {
              label: options.seriesLabel,
              data: model.counts,
              backgroundColor: options.color || colors.accent,
              borderWidth: 0,
              borderRadius: 2,
              maxBarThickness: options.horizontal ? 16 : 44
            }
          ]
        },
        options: baseOptions({ legend: false, horizontal: options.horizontal })
      }
    });
  }

  /* --- panels -------------------------------------------------------------- */

  function rangeValue() {
    return rangeSelect ? rangeSelect.value : mapping.DEFAULT_RANGE;
  }

  async function loadTrends(token) {
    var key = "trends";
    var meta = mapping.rangeMeta(rangeValue());
    beginPanel(key);
    try {
      var payload = await AIRS.request(
        "/api/v1/dashboard/trends?range=" +
          encodeURIComponent(rangeValue()) +
          "&bucket=" +
          encodeURIComponent(meta.bucket)
      );
      if (token !== generation) {
        return;
      }
      var model = mapping.trendModel(payload, meta.label);
      refs(key).hint.textContent = meta.label + " · " + model.bucket + " buckets · counts";
      if (model.empty) {
        showEmpty(
          key,
          "No events or incidents in this range.",
          "The series starts when events are ingested or a detection creates an incident."
        );
        return;
      }
      fillTable(
        key,
        "Events and incidents per " + model.bucket + " bucket — " + meta.label + " (bucket starts in UTC)",
        [
          { label: "Bucket start (UTC)" },
          { label: "Events", numeric: true },
          { label: "Incidents", numeric: true }
        ],
        model.rows.map(function (row) {
          return [row.bucket_start, row.events, row.incidents];
        })
      );
      drawTrends(key, model);
    } catch (error) {
      if (token !== generation) {
        return;
      }
      showError(key, error, function () {
        loadTrends(generation);
      });
    }
  }

  async function loadRuleFrequency(token) {
    var key = "rule-frequency";
    var meta = mapping.rangeMeta(rangeValue());
    beginPanel(key);
    try {
      var payload = await AIRS.request(
        "/api/v1/analytics/rule-frequency?range=" +
          encodeURIComponent(rangeValue()) +
          "&limit=" +
          String(RULE_LIMIT)
      );
      if (token !== generation) {
        return;
      }
      var model = mapping.ruleFrequencyModel(payload, meta.label);
      refs(key).hint.textContent = meta.label + " · top " + RULE_LIMIT + " rule versions · detections";
      if (model.empty) {
        showEmpty(
          key,
          "No detections in this range.",
          "A rule appears here once it has produced a detection from persisted events."
        );
        return;
      }
      fillTable(
        key,
        "Detections per rule and rule version — " + meta.label,
        [
          { label: "Rule" },
          { label: "Rule key" },
          { label: "Version", numeric: true },
          { label: "Detections", numeric: true }
        ],
        model.rows.map(function (row) {
          return [row.name, row.rule_key, row.rule_version, row.count];
        })
      );
      drawBars(key, model, { seriesLabel: "Detections", horizontal: true });
    } catch (error) {
      if (token !== generation) {
        return;
      }
      showError(key, error, function () {
        loadRuleFrequency(generation);
      });
    }
  }

  async function loadFalsePositives(token) {
    var key = "false-positives";
    var meta = mapping.rangeMeta(rangeValue());
    beginPanel(key);
    try {
      var payload = await AIRS.request(
        "/api/v1/analytics/false-positives?range=" +
          encodeURIComponent(rangeValue()) +
          "&bucket=day"
      );
      if (token !== generation) {
        return;
      }
      var model = mapping.falsePositivesModel(payload, meta.label);
      refs(key).hint.textContent = meta.label + " · daily buckets · closures";
      if (model.empty) {
        showEmpty(
          key,
          "No incidents closed as false positive in this range.",
          "Only incidents an analyst has closed with the false_positive status are counted."
        );
        return;
      }
      fillTable(
        key,
        "Incidents closed as false positive per UTC day — " + meta.label,
        [{ label: "Day start (UTC)" }, { label: "Closures", numeric: true }],
        model.rows.map(function (row) {
          return [row.bucket_start, row.count];
        })
      );
      if (model.byRule.length) {
        appendTable(
          refs(key).table,
          "Closed incidents by rule key (context only, not a rule-quality measure)",
          [{ label: "Rule key" }, { label: "Closures", numeric: true }],
          model.byRule.map(function (row) {
            return [row.rule_key, row.count];
          })
        );
      }
      drawBars(key, model, { seriesLabel: "False-positive closures", horizontal: false });
    } catch (error) {
      if (token !== generation) {
        return;
      }
      showError(key, error, function () {
        loadFalsePositives(generation);
      });
    }
  }

  async function loadResponseOutcomes(token) {
    var key = "response-outcomes";
    var meta = mapping.rangeMeta(rangeValue());
    beginPanel(key);
    try {
      var payload = await AIRS.request(
        "/api/v1/analytics/response-outcomes?range=" + encodeURIComponent(rangeValue())
      );
      if (token !== generation) {
        return;
      }
      var model = mapping.responseOutcomeModel(payload, meta.label);
      refs(key).hint.textContent = meta.label + " · actions by status · includes dry runs";
      if (model.empty) {
        showEmpty(
          key,
          "No response actions in this range.",
          "Actions appear once one is proposed from an incident; dry-run outcomes are counted too."
        );
        return;
      }
      fillTable(
        key,
        "Response actions by status — " + meta.label,
        [{ label: "Status" }, { label: "Actions", numeric: true }],
        model.statusRows.map(function (row) {
          return [row.label, row.count];
        })
      );
      if (model.actionRows.length) {
        appendTable(
          refs(key).table,
          "Response actions by action type — " + meta.label,
          [{ label: "Action type" }, { label: "Actions", numeric: true }],
          model.actionRows.map(function (row) {
            return [row.action_type, row.count];
          })
        );
      }
      drawBars(key, model, { seriesLabel: "Response actions", horizontal: true });
    } catch (error) {
      if (token !== generation) {
        return;
      }
      showError(key, error, function () {
        loadResponseOutcomes(generation);
      });
    }
  }

  function loadAll() {
    generation += 1;
    var token = generation;
    var meta = mapping.rangeMeta(rangeValue());
    if (rangeNote) {
      rangeNote.textContent =
        "Showing " + meta.label.toLowerCase() + " · " + meta.bucketLabel + " buckets · times in UTC.";
    }
    loadTrends(token);
    loadRuleFrequency(token);
    loadFalsePositives(token);
    loadResponseOutcomes(token);
  }

  if (!chartsAvailable()) {
    if (chartBanner) {
      chartBanner.hidden = false;
    }
    root.dataset.charts = "unavailable";
  }

  if (rangeSelect) {
    rangeSelect.addEventListener("change", loadAll);
  }

  loadAll();
})(window);
