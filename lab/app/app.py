"""Small notes web application used as the test workload for the security assessment.

It has a login form, a page counter and a notes list stored in Redis, so that
the traffic between the reverse proxy, the application and the cache can be
inspected. The demo account and secrets are synthetic and exist only in this lab.
"""
import os

import redis
from flask import Flask, redirect, request, session

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-me")

cache = redis.Redis(
    host=os.environ.get("REDIS_HOST", "redis"),
    port=6379,
    password=os.environ.get("REDIS_PASSWORD") or None,
    decode_responses=True,
)

USERS = {"alice": "Wonderland2026!"}  # synthetic demo account


@app.get("/")
def index():
    hits = cache.incr("hits")
    user = session.get("user", "guest")
    return f"<h1>Notes</h1><p>Hello {user}. Visits: {hits}</p>"


@app.post("/login")
def login():
    name = request.form.get("username", "")
    password = request.form.get("password", "")
    if USERS.get(name) == password:
        session["user"] = name
        cache.lpush("logins", name)
        return redirect("/notes")
    return "Invalid credentials", 401


@app.get("/notes")
def list_notes():
    return {"notes": cache.lrange("notes", 0, -1)}


@app.post("/notes")
def add_note():
    if "user" not in session:
        return "Login required", 401
    cache.rpush("notes", request.form.get("text", ""))
    return {"status": "saved"}, 201


@app.get("/health")
def health():
    return {"status": "ok"}
