/* Analytics data mapping (`docs/03` §6, §8).
 *
 * Pure translation from the analytics API payloads to the shapes the charts and
 * their accessible data tables render. There is no DOM access and no network
 * here, so the mapping stays separate from presentation and can be exercised on
 * its own. Every number is copied from the payload: nothing is generated,
 * smoothed, interpolated or replaced, and an empty payload stays empty instead
 * of becoming a zero-filled series (`docs/13` §5).
 */
(function (global) {
  "use strict";

  var AIRS = (global.AIRS = global.AIRS || {});

  /* Range to bucket (`docs/06` §4.2). Only the documented pairs are used and
     none of them can exceed the 200-point cap: 1h and 24h use hourly buckets,
     7d and 30d use daily buckets. */
  var RANGES = {
    "1h": { label: "Last hour", bucket: "hour", bucketLabel: "hourly" },
    "24h": { label: "Last 24 hours", bucket: "hour", bucketLabel: "hourly" },
    "7d": { label: "Last 7 days", bucket: "day", bucketLabel: "daily" },
    "30d": { label: "Last 30 days", bucket: "day", bucketLabel: "daily" }
  };
  var DEFAULT_RANGE = "24h";

  function rangeMeta(key) {
    return RANGES[key] || RANGES[DEFAULT_RANGE];
  }

  function isKnownRange(key) {
    return Object.prototype.hasOwnProperty.call(RANGES, key);
  }

  function stateLabel(value) {
    return String(value || "").replace(/_/g, " ");
  }

  function isoLabel(value) {
    return value === null || value === undefined ? "—" : String(value);
  }

  function utcDate(value) {
    var date = new Date(value);
    return Number.isNaN(date.getTime()) ? null : date;
  }

  function bucketLabel(value, bucket) {
    var date = utcDate(value);
    if (!date) {
      return isoLabel(value);
    }
    if (bucket === "day") {
      return date.toLocaleDateString(undefined, {
        timeZone: "UTC",
        month: "short",
        day: "numeric"
      });
    }
    return date.toLocaleString(undefined, {
      timeZone: "UTC",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false
    });
  }

  function sum(values) {
    return values.reduce(function (total, value) {
      return total + (Number(value) || 0);
    }, 0);
  }

  /* --- GET /api/v1/dashboard/trends ---------------------------------------- */

  function trendModel(payload, rangeLabel) {
    payload = payload || {};
    var points = Array.isArray(payload.points) ? payload.points : [];
    var rows = points.map(function (point) {
      return {
        bucket_start: isoLabel(point.bucket_start),
        events: point.events,
        incidents: point.incidents
      };
    });
    var events = rows.map(function (row) {
      return row.events;
    });
    var incidents = rows.map(function (row) {
      return row.incidents;
    });
    var eventsTotal = sum(events);
    var incidentsTotal = sum(incidents);
    return {
      bucket: payload.bucket || "hour",
      rows: rows,
      labels: points.map(function (point) {
        return bucketLabel(point.bucket_start, payload.bucket);
      }),
      events: events,
      incidents: incidents,
      totals: { events: eventsTotal, incidents: incidentsTotal },
      empty: rows.length === 0 || (eventsTotal === 0 && incidentsTotal === 0),
      ariaLabel:
        "Line chart. Events and incidents per " +
        (payload.bucket || "hour") +
        " bucket, " +
        rangeLabel +
        ". " +
        eventsTotal +
        " events and " +
        incidentsTotal +
        " incidents in total. The same values are listed in the data table below."
    };
  }

  /* --- GET /api/v1/analytics/rule-frequency -------------------------------- */

  function ruleFrequencyModel(payload, rangeLabel) {
    payload = payload || {};
    var results = Array.isArray(payload.results) ? payload.results : [];
    var rows = results.map(function (item) {
      return {
        rule_id: item.rule_id,
        rule_key: item.rule_key,
        name: item.name,
        rule_version: item.rule_version,
        count: item.count,
        label: String(item.name) + " · v" + String(item.rule_version)
      };
    });
    var shown = sum(
      rows.map(function (row) {
        return row.count;
      })
    );
    return {
      rows: rows,
      labels: rows.map(function (row) {
        return row.label;
      }),
      counts: rows.map(function (row) {
        return row.count;
      }),
      total: typeof payload.total === "number" ? payload.total : shown,
      empty: rows.length === 0,
      ariaLabel:
        "Horizontal bar chart. Detections per detection rule and rule version, " +
        rangeLabel +
        ". " +
        rows.length +
        " rule version(s) and " +
        shown +
        " detections shown. The same values are listed in the data table below."
    };
  }

  /* --- GET /api/v1/analytics/false-positives ------------------------------- */

  function falsePositivesModel(payload, rangeLabel) {
    payload = payload || {};
    var buckets = Array.isArray(payload.by_bucket) ? payload.by_bucket : [];
    var rows = buckets.map(function (bucket) {
      return { bucket_start: isoLabel(bucket.bucket_start), count: bucket.count };
    });
    var byRule = (Array.isArray(payload.by_rule) ? payload.by_rule : []).map(function (item) {
      return { rule_key: item.rule_key, count: item.count };
    });
    var total =
      typeof payload.total === "number"
        ? payload.total
        : sum(
            rows.map(function (row) {
              return row.count;
            })
          );
    return {
      rows: rows,
      labels: buckets.map(function (bucket) {
        return bucketLabel(bucket.bucket_start, "day");
      }),
      counts: rows.map(function (row) {
        return row.count;
      }),
      byRule: byRule,
      total: total,
      empty: total === 0,
      ariaLabel:
        "Bar chart. Incidents closed as false positive per UTC day, " +
        rangeLabel +
        ". " +
        total +
        " closure(s) in total. Analyst feedback, not independently verified ground truth. The same values are listed in the data table below."
    };
  }

  /* --- GET /api/v1/analytics/response-outcomes ----------------------------- */

  function responseOutcomeModel(payload, rangeLabel) {
    payload = payload || {};
    var byStatus = payload.by_status || {};
    var statusRows = Object.keys(byStatus).map(function (key) {
      return { key: key, label: stateLabel(key), count: byStatus[key] };
    });
    var byActionType = payload.by_action_type || {};
    var actionRows = Object.keys(byActionType)
      .map(function (key) {
        return { action_type: key, count: byActionType[key] };
      })
      .sort(function (left, right) {
        return right.count - left.count || left.action_type.localeCompare(right.action_type);
      });
    var total = typeof payload.total === "number" ? payload.total : 0;
    return {
      statusRows: statusRows,
      actionRows: actionRows,
      labels: statusRows.map(function (row) {
        return row.label;
      }),
      counts: statusRows.map(function (row) {
        return row.count;
      }),
      total: total,
      empty: total === 0,
      ariaLabel:
        "Horizontal bar chart. Response actions created, by status, " +
        rangeLabel +
        ". " +
        total +
        " action(s) in total; dry-run outcomes are included. The same values are listed in the data table below."
    };
  }

  AIRS.analytics = {
    RANGES: RANGES,
    DEFAULT_RANGE: DEFAULT_RANGE,
    rangeMeta: rangeMeta,
    isKnownRange: isKnownRange,
    bucketLabel: bucketLabel,
    trendModel: trendModel,
    ruleFrequencyModel: ruleFrequencyModel,
    falsePositivesModel: falsePositivesModel,
    responseOutcomeModel: responseOutcomeModel
  };
})(typeof window !== "undefined" ? window : globalThis);
