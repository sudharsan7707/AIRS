/* Sign-in form (`docs/06` §2.1).
 * Failures are shown inline with the request id; the password field is
 * cleared and refocused. No value is stored anywhere.
 */
(function (global) {
  "use strict";

  var form = document.getElementById("login-form");
  if (!form) {
    return;
  }

  var errorBox = document.getElementById("login-error");
  var submit = document.getElementById("login-submit");

  function describe(error) {
    if (error.status === 429) {
      var wait = error.retryAfter || 60;
      return "Too many sign-in attempts. Wait " + wait + " seconds and try again.";
    }
    if (error.status === 422) {
      return "Enter both a username and a password.";
    }
    var message = error.message || "Sign-in failed.";
    if (error.requestId) {
      message += " (request " + error.requestId + ")";
    }
    return message;
  }

  function fail(message) {
    errorBox.textContent = message;
    errorBox.hidden = false;
    submit.disabled = false;
    submit.textContent = "Sign in";
    form.password.value = "";
    form.password.focus();
  }

  form.addEventListener("submit", async function (event) {
    event.preventDefault();
    errorBox.hidden = true;
    submit.disabled = true;
    submit.textContent = "Signing in…";

    try {
      await global.AIRS.request("/api/v1/auth/login", {
        method: "POST",
        body: {
          username: form.username.value.trim(),
          password: form.password.value,
          remember: form.remember.checked
        }
      });
      global.location.assign("/");
    } catch (error) {
      fail(describe(error));
    }
  });
})(window);
