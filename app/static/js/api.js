/* Client API access (`docs/03` §8).
 *
 * Every request goes through this module. It fetches a CSRF token from
 * /api/v1/auth/csrf, sends it as X-CSRF-Token on mutations, sends cookies with
 * credentials "same-origin", and parses the error envelope from docs/06 §1.5.
 * No token or secret is ever written to localStorage or sessionStorage.
 */
(function (global) {
  "use strict";

  var csrfToken = null;
  var redirecting = false;

  function ApiError(message, options) {
    options = options || {};
    this.name = "ApiError";
    this.message = message;
    this.status = options.status || 0;
    this.code = options.code || "INTERNAL_ERROR";
    this.requestId = options.requestId || "";
    this.retryAfter = options.retryAfter || null;
    this.details = options.details || [];
  }
  ApiError.prototype = Object.create(Error.prototype);
  ApiError.prototype.constructor = ApiError;

  function headerRequestId(response) {
    return response.headers.get("X-Request-Id") || "";
  }

  function redirectToLogin() {
    if (redirecting) {
      return;
    }
    redirecting = true;
    if (global.location.pathname !== "/login") {
      global.location.assign("/login");
    }
  }

  async function ensureCsrf(force) {
    if (csrfToken && !force) {
      return csrfToken;
    }
    var response = await fetch("/api/v1/auth/csrf", {
      method: "GET",
      credentials: "same-origin",
      headers: { Accept: "application/json" }
    });
    if (!response.ok) {
      throw new ApiError("Could not obtain a CSRF token.", {
        status: response.status,
        code: "CSRF_ERROR",
        requestId: headerRequestId(response)
      });
    }
    var payload = await response.json();
    csrfToken = payload.csrf_token;
    return csrfToken;
  }

  function parseBody(text) {
    if (!text) {
      return null;
    }
    try {
      return JSON.parse(text);
    } catch (error) {
      return null;
    }
  }

  async function request(path, options) {
    options = options || {};
    var method = (options.method || "GET").toUpperCase();
    var headers = Object.assign({ Accept: "application/json" }, options.headers || {});
    var body = options.body;

    if (body !== undefined && body !== null && method !== "GET") {
      headers["Content-Type"] = "application/json";
      headers["X-CSRF-Token"] = await ensureCsrf();
      body = JSON.stringify(body);
    }

    var response = await fetch(path, {
      method: method,
      headers: headers,
      body: body,
      credentials: "same-origin"
    });

    var text = await response.text();
    var payload = parseBody(text);

    if (!response.ok) {
      var envelope = (payload && payload.error) || {};
      if (response.status === 401) {
        redirectToLogin();
      }
      if (response.status === 403 && envelope.code === "CSRF_ERROR") {
        csrfToken = null;
      }
      throw new ApiError(envelope.message || "The request failed.", {
        status: response.status,
        code: envelope.code || "INTERNAL_ERROR",
        requestId: envelope.request_id || headerRequestId(response),
        retryAfter: response.headers.get("Retry-After"),
        details: envelope.details || []
      });
    }

    if (response.status === 204) {
      return null;
    }
    return payload;
  }

  global.AIRS = {
    request: request,
    ensureCsrf: ensureCsrf,
    redirectToLogin: redirectToLogin,
    ApiError: ApiError
  };
})(window);
