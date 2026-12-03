"""Public deployment publishes explicitly redistribution-licensed sources only."""
import os

PUBLIC_SOURCES = ("Carpathian",)

def public_mode():
    return os.getenv("NULLTRACE_PUBLIC") == "1"

def public_query(query, threat):
    if public_mode():
        return query.filter(threat.source.in_(PUBLIC_SOURCES))
    return query
