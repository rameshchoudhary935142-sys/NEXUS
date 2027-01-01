import os
import secrets
from datetime import datetime, timezone
from functools import wraps

import psycopg
from psycopg.rows import dict_row
from flask import Flask, flash, redirect, render_template, request, session, url_for
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DATABASE_URL = os.environ["DATABASE_URL"].strip()


def connect_database():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, prepare_threshold=None)


def create_table():
    with connect_database() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)


create_table()


def register_user(username, password):
    password_hash = generate_password_hash(password)
    try:
        with connect_database() as conn:
            conn.execute(
                "INSERT INTO users (username, password, created_at) VALUES (%s, %s, %s)",
                (username, password_hash, datetime.now(timezone.utc).isoformat())
            )
        return True
    except psycopg.errors.UniqueViolation:
        return False


def login_user(username, password):
    with connect_database() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username = %s", (username,)
        ).fetchone()
    return user if user and check_password_hash(user["password"], password) else None


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Pehle login karo.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return render_template("home.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not (3 <= len(username) <= 24) or not username.replace("_", "").isalnum():
            flash("Username 3-24 characters ka ho; letters, numbers aur _ use karo.", "error")
        elif len(password) < 8:
            flash("Password kam se kam 8 characters ka rakho.", "error")
        elif password != confirm:
            flash("Dono passwords match nahi kar rahe.", "error")
        elif register_user(username, password):
            flash("Account ban gaya! Ab login karo.", "success")
            return redirect(url_for("login"))
        else:
            flash("Ye username pehle se registered hai.", "error")

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = login_user(username, password)
        if user:
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("dashboard"))
        flash("Username ya password galat hai.", "error")
    return render_template("login.html")


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", username=session["username"])


@app.route("/logout")
def logout():
    session.clear()
    flash("Aap logout ho gaye.", "success")
    return redirect(url_for("home"))


if __name__ == "__main__":
    app.run(debug=False)
