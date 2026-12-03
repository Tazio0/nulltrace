"""Single-operator authentication using deployment-provided credentials."""
import os
import secrets
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials

basic = HTTPBasic(auto_error=False)

def require_analyst(credentials: HTTPBasicCredentials | None = Depends(basic)):
    username = os.getenv("NULLTRACE_USERNAME")
    password = os.getenv("NULLTRACE_PASSWORD")
    if not username or not password or len(password) < 16:
        raise HTTPException(503, "Operator authentication is not configured")
    if credentials:
        user_ok = secrets.compare_digest(credentials.username.encode(), username.encode())
        pass_ok = secrets.compare_digest(credentials.password.encode(), password.encode())
        if user_ok and pass_ok:
            return username
    raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Basic realm=\"NullTrace\""})
