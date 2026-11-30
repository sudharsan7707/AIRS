"""Local entry point: ``python run.py``.

Kept deliberately minimal (`docs/17` structure rules): it builds the
application through the factory and starts the single local process on
``AIRS_HOST:AIRS_PORT``. The reloader stays off because the application is
documented to run as one process (`docs/18` ADR-004).

When ``AIRS_REALTIME_ENABLED=true`` the Socket.IO server is started through
``socketio.run`` so the WebSocket upgrade is served by the same process;
otherwise the plain Flask server is used and only the polling fallback exists.
Werkzeug's development server is acceptable here because the documented
deployment binds to loopback on a single laboratory machine.
"""

from __future__ import annotations

from app import create_app

app = create_app()

if __name__ == "__main__":
    socketio = app.extensions.get("airs_socketio")
    options = {
        "host": app.config["HOST"],
        "port": app.config["PORT"],
        "debug": app.config["DEBUG"],
        "use_reloader": False,
    }
    if socketio is not None:
        socketio.run(app, allow_unsafe_werkzeug=True, **options)
    else:
        app.run(threaded=True, **options)
