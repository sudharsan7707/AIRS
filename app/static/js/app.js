/* Application shell behaviour (`docs/03` §2, §4).
 * Only controls that exist are wired; nothing is attached to a feature that
 * ships in a later milestone.
 */
(function (global) {
  "use strict";

  var AIRS = global.AIRS;

  function showToast(message, variant) {
    var region = document.getElementById("toast-region");
    if (!region) {
      return;
    }
    var node = document.createElement("div");
    node.className = "toast" + (variant === "error" ? " toast--error" : "");
    node.setAttribute("role", "status");
    node.textContent = message;
    region.appendChild(node);
    global.setTimeout(function () {
      node.remove();
    }, 6000);
  }

  AIRS.toast = showToast;

  var shell = document.getElementById("app-shell");
  var toggle = document.getElementById("sidebar-toggle");

  if (shell && toggle) {
    toggle.addEventListener("click", function () {
      var collapsed = shell.classList.toggle("is-sidebar-collapsed");
      toggle.setAttribute("aria-expanded", collapsed ? "false" : "true");
    });
  }

  var logoutButton = document.getElementById("logout-button");
  if (logoutButton) {
    logoutButton.addEventListener("click", async function () {
      logoutButton.disabled = true;
      try {
        await AIRS.request("/api/v1/auth/logout", { method: "POST" });
        global.location.assign("/login");
      } catch (error) {
        logoutButton.disabled = false;
        showToast(error.message || "Sign-out failed.", "error");
      }
    });
  }
})(window);
