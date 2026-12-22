from datetime import datetime, timedelta

from log_analyzer.models import Event

T0 = datetime(2026, 3, 2, 12, 0, 0)


def ev(i, offset_s, etype="LOGIN_FAILED", user="bob", ip="203.0.113.9", msg=""):
    return Event(i, T0 + timedelta(seconds=offset_s), "test", etype, user, ip, msg)


def failures(n, step=10, user="bob", ip="203.0.113.9", start_id=1, start_offset=0):
    return [ev(start_id + k, start_offset + k * step, "LOGIN_FAILED", user, ip) for k in range(n)]
