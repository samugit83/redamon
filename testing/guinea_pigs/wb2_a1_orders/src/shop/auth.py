from functools import wraps

from flask import abort, session


def current_user_id():
    return session.get("uid")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user_id() is None:
            abort(401)
        return view(*args, **kwargs)
    return wrapped
