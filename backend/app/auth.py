"""Single-operator authentication with bounded per-client failure throttling."""
import os
from backend.app.public_mode import public_mode
import secrets
import time
from threading import Lock
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPBasic, HTTPBasicCredentials

basic = HTTPBasic(auto_error=False)
_failures = {}
_lock = Lock()
WINDOW = 60
MAX_FAILURES = 10
MAX_CLIENTS = 4096

def require_analyst(request: Request, credentials: HTTPBasicCredentials | None = Depends(basic)):
    if public_mode() and request.method == "GET":
        return "public-reader"
    username = os.getenv("NULLTRACE_USERNAME")
    password = os.getenv("NULLTRACE_PASSWORD")
    if not username or not password or len(password) < 16:
        raise HTTPException(503, "Operator authentication is not configured")
    client = request.client.host if request.client else "unknown"
    now = time.monotonic()
    with _lock:
        start, count = _failures.get(client, (now, 0))
        if now - start >= WINDOW:
            start, count = now, 0
        if count >= MAX_FAILURES:
            raise HTTPException(429, "Too many authentication attempts", headers={"Retry-After": str(max(1, int(WINDOW - (now-start))))})
        valid = False
        if credentials:
            user_ok = secrets.compare_digest(credentials.username.encode(), username.encode())
            pass_ok = secrets.compare_digest(credentials.password.encode(), password.encode())
            valid = user_ok and pass_ok
        if valid:
            _failures.pop(client, None)
            return username
        if credentials:
            if len(_failures) >= MAX_CLIENTS and client not in _failures:
                expired = [key for key, (when, _) in _failures.items() if now - when >= WINDOW]
                for key in expired:
                    _failures.pop(key, None)
                if len(_failures) >= MAX_CLIENTS:
                    raise HTTPException(429, "Too many authentication attempts", headers={"Retry-After": str(WINDOW)})
            _failures[client] = (start, count + 1)
    raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Basic realm=\"NullTrace\""})
