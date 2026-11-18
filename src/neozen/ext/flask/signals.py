"""Signals sent at sign-in and sign-out, as Flask and Flask-Login do.

Sent by `login_user` and `logout_user`, in the request (receivers can use
`flask.session`), with the application as sender, and after the session
is created or revoked. Receivers get keyword arguments: `user`,
`ip_address` and `user_agent`.

Example:
    from neozen.ext.flask import user_logged_in

    @user_logged_in.connect_via(app)
    def clear_per_user_keys(sender, *, user, **extra):
        session.pop("cart", None)
"""

from __future__ import annotations

from blinker import Namespace

_signals = Namespace()

user_logged_in = _signals.signal("user-logged-in")
user_logged_out = _signals.signal("user-logged-out")
