from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
import sqlite3
from database import init_db, get_conn, log_event
from security import is_valid_email, is_strong_password, hash_password, verify_password

app = Flask(__name__)
app.config["SECRET_KEY"] = "9d8923cb388af0e2b67ee624f367d0aaebb9be64398ce07ce16e429277d7c614"  # change later
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# initialise database when app starts
init_db()

# When deployed with HTTPS later, we will also set:
# app.config["SESSION_COOKIE_SECURE"] = True

def current_user_email():
    return session.get("user_email")

def login_required():
    if not current_user_email():
        abort(403)

@app.route("/")
def home():
    if current_user_email():
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

@app.route("/privacy")
def privacy():
    return render_template("privacy.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        full_name = (request.form.get("full_name") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        phone = (request.form.get("phone") or "").strip()
        password = request.form.get("password") or ""
        consent = 1 if request.form.get("consent") == "on" else 0

        if not full_name:
            flash("Full name is required.")
            return render_template("register.html")

        if not is_valid_email(email):
            flash("Please enter a valid email.")
            return render_template("register.html")

        if not is_strong_password(password):
            flash("Password must be at least 8 characters and include letters + numbers.")
            return render_template("register.html")

        if consent != 1:
            flash("You must consent to data collection to create an account.")
            return render_template("register.html")

        pw_hash = hash_password(password)

        try:
            conn = get_conn()
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO users(full_name, email, phone, password_hash, consent) VALUES(?,?,?,?,?)",
                (full_name, email, phone, pw_hash, consent)
            )
            conn.commit()
            conn.close()

            log_event("REGISTER_SUCCESS", email, request.remote_addr)
            flash("Account created. Please log in.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            log_event("REGISTER_EMAIL_EXISTS", email, request.remote_addr)
            flash("That email is already registered.")
            return render_template("register.html")

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""

        conn = get_conn()
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE email = ?", (email,))
        user = cur.fetchone()
        conn.close()

        if not user or not verify_password(password, user["password_hash"]):
            log_event("LOGIN_FAILED", email, request.remote_addr)
            flash("Invalid email or password.")
            return render_template("login.html")

        # success
        session.clear()
        session["user_email"] = user["email"]

        conn = get_conn()
        cur = conn.cursor()
        cur.execute("UPDATE users SET last_login = datetime('now') WHERE email = ?", (email,))
        conn.commit()
        conn.close()

        log_event("LOGIN_SUCCESS", email, request.remote_addr)
        return redirect(url_for("dashboard"))

    return render_template("login.html")

@app.route("/dashboard", methods=["GET", "POST"])
def dashboard():
    login_required()
    email = current_user_email()

    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT id, full_name, email, phone, created_at, last_login FROM users WHERE email = ?", (email,))
    user = cur.fetchone()
    conn.close()

    if not user:
        session.clear()
        abort(403)

    # Update profile (simple)
    if request.method == "POST":
        full_name = (request.form.get("full_name") or "").strip()
        phone = (request.form.get("phone") or "").strip()

        if not full_name:
            flash("Full name cannot be empty.")
            return render_template("dashboard.html", user=user)

        conn = get_conn()
        cur = conn.cursor()
        cur.execute("UPDATE users SET full_name = ?, phone = ? WHERE email = ?", (full_name, phone, email))
        conn.commit()
        conn.close()

        log_event("PROFILE_UPDATED", email, request.remote_addr)
        flash("Profile updated.")
        return redirect(url_for("dashboard"))

    return render_template("dashboard.html", user=user)

@app.route("/delete-account", methods=["GET", "POST"])
def delete_account():
    login_required()
    email = current_user_email()

    if request.method == "POST":
        # PDPA-style deletion request
        conn = get_conn()
        cur = conn.cursor()
        cur.execute("DELETE FROM users WHERE email = ?", (email,))
        conn.commit()
        conn.close()

        log_event("ACCOUNT_DELETED", email, request.remote_addr)
        session.clear()
        flash("Your account has been deleted.")
        return redirect(url_for("login"))

    return render_template("delete_account.html")

@app.route("/logout")
def logout():
    if current_user_email():
        log_event("LOGOUT", current_user_email(), request.remote_addr)
    session.clear()
    return redirect(url_for("login"))

@app.errorhandler(403)
def forbidden(e):
    return "403 Forbidden", 403

if __name__ == "__main__":
    app.run(debug=True)
