/* Notification bell (`docs/06` §10, `docs/18` ADR-041).
 *
 * The badge refreshes on a realtime change and whenever the panel is opened.
 * It never starts its own timer while the shared transport is running, so the
 * page makes one set of requests instead of two competing polls.
 */
(function (global) {
  "use strict";

  var AIRS = global.AIRS;
  var root = document.getElementById("notifications");
  if (!root) {
    return;
  }

  var toggle = document.getElementById("notification-toggle");
  var panel = document.getElementById("notification-panel");
  var list = document.getElementById("notification-list");
  var countBadge = document.getElementById("notification-count");
  var readAll = document.getElementById("notification-read-all");
  var state = { items: [], loaded: false, polling: null };

  function setCount(value) {
    if (value > 0) {
      countBadge.hidden = false;
      countBadge.textContent = value > 99 ? "99+" : String(value);
    } else {
      countBadge.hidden = true;
    }
  }

  function relativeTime(value) {
    var date = new Date(value);
    if (Number.isNaN(date.getTime())) {
      return "";
    }
    var seconds = Math.round((Date.now() - date.getTime()) / 1000);
    if (seconds < 60) {
      return "just now";
    }
    if (seconds < 3600) {
      return Math.floor(seconds / 60) + " min ago";
    }
    if (seconds < 86400) {
      return Math.floor(seconds / 3600) + " h ago";
    }
    return date.toLocaleDateString();
  }

  function render(items) {
    list.textContent = "";
    if (!items.length) {
      var empty = document.createElement("li");
      empty.className = "panel__hint panel__hint--padded";
      empty.textContent = "No notifications.";
      list.appendChild(empty);
      return;
    }

    items.forEach(function (item) {
      var row = document.createElement("li");
      row.className = "notification-item" + (item.read_at ? "" : " notification-item--unread");

      var button = document.createElement("button");
      button.type = "button";
      button.className = "notification-item__button";
      var title = document.createElement("span");
      title.className = "notification-item__title";
      title.textContent = item.title;
      button.appendChild(title);
      var message = document.createElement("span");
      message.className = "notification-item__meta";
      message.textContent = item.message;
      button.appendChild(message);
      var meta = document.createElement("span");
      meta.className = "notification-item__meta";
      meta.textContent = item.kind.replace(/_/g, " ") + " · " + relativeTime(item.created_at);
      button.appendChild(meta);

      button.addEventListener("click", async function () {
        if (!item.read_at) {
          try {
            var payload = await AIRS.request(
              "/api/v1/notifications/" + item.id + "/read",
              { method: "POST", body: {} }
            );
            item.read_at = payload.notification.read_at;
            setCount(payload.unread_count);
            row.classList.remove("notification-item--unread");
          } catch (error) {
            AIRS.toast(error.message || "The notification could not be marked read.", "error");
          }
        }
        if (item.entity_type === "incident" && item.entity_id) {
          global.location.assign("/incidents");
        }
      });
      row.appendChild(button);
      list.appendChild(row);
    });
  }

  async function load() {
    try {
      var payload = await AIRS.request("/api/v1/notifications?limit=20");
      state.items = payload.data;
      state.loaded = true;
      setCount(payload.unread_count);
      if (!panel.hidden) {
        render(state.items);
      }
    } catch (error) {
      if (error.status === 401) {
        return;
      }
      if (!panel.hidden) {
        list.textContent = "";
        var row = document.createElement("li");
        row.className = "panel__hint panel__hint--padded";
        row.textContent = error.message || "Notifications could not be loaded.";
        list.appendChild(row);
      }
    }
  }

  toggle.addEventListener("click", function () {
    var opening = panel.hidden;
    panel.hidden = !opening;
    toggle.setAttribute("aria-expanded", String(opening));
    if (opening) {
      if (state.loaded) {
        render(state.items);
      } else {
        list.textContent = "";
        var loading = document.createElement("li");
        loading.className = "panel__hint panel__hint--padded";
        loading.textContent = "Loading notifications…";
        list.appendChild(loading);
      }
      load();
    }
  });

  readAll.addEventListener("click", async function () {
    try {
      await AIRS.request("/api/v1/notifications/read-all", { method: "POST", body: {} });
      setCount(0);
      state.items.forEach(function (item) {
        if (!item.read_at) {
          item.read_at = new Date().toISOString();
        }
      });
      render(state.items);
    } catch (error) {
      AIRS.toast(error.message || "Notifications could not be marked read.", "error");
    }
  });

  document.addEventListener("click", function (event) {
    if (!root.contains(event.target) && !panel.hidden) {
      panel.hidden = true;
      toggle.setAttribute("aria-expanded", "false");
    }
  });

  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && !panel.hidden) {
      panel.hidden = true;
      toggle.setAttribute("aria-expanded", "false");
      toggle.focus();
    }
  });

  load();

  /* Refresh on a change from the shared transport. The fallback timer only
   * runs on a page where realtime.js is absent, so there is never a second
   * polling loop competing with the page's own cadence. */
  if (AIRS.realtime && AIRS.realtime.onChange) {
    AIRS.realtime.onChange(function (change) {
      if (change && (change.topic === "notification.created" || change.entity_type === "incident")) {
        load();
      }
    });
  } else {
    state.polling = global.setInterval(load, 60000);
  }
})(window);
