import os
import sqlite3
from datetime import datetime
from functools import wraps
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key-in-production")

DB_PATH = os.path.join(os.path.dirname(__file__), "expenses.db")
CATEGORIES = ["Food", "Travel", "Study", "Hostel", "Other"]


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def get_month_keys():
    now = datetime.now()
    current_ym = now.strftime("%Y-%m")
    year = now.year
    month = now.month - 1
    if month == 0:
        month = 12
        year -= 1
    prev_ym = f"{year:04d}-{month:02d}"
    return current_ym, prev_ym


def init_db():
    current_ym, _ = get_month_keys()
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                monthly_budget REAL NOT NULL DEFAULT 5000.0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS expenses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                amount REAL NOT NULL,
                expense_month TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        """)
        cols = [row["name"] for row in conn.execute("PRAGMA table_info(expenses)").fetchall()]
        if "user_id" not in cols:
            conn.execute("ALTER TABLE expenses ADD COLUMN user_id INTEGER NOT NULL DEFAULT 1")
        if "expense_month" not in cols:
            conn.execute(
                "ALTER TABLE expenses ADD COLUMN expense_month TEXT NOT NULL DEFAULT ?",
                (current_ym,),
            )
        conn.commit()


def login_required(view_func):
    @wraps(view_func)
    def wrapped_view(**kwargs):
        if "user_id" not in session:
            flash("Please login first to access your expense dashboard.", "warning")
            return redirect(url_for("login"))
        return view_func(**kwargs)

    return wrapped_view


@app.context_processor
def inject_user():
    return {
        "current_user_id": session.get("user_id"),
        "current_user_name": session.get("user_name"),
    }


@app.route("/signup", methods=["GET", "POST"])
def signup():
    init_db()
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        budget_raw = request.form.get("monthly_budget", "5000").strip()

        if not name or not email or len(password) < 6:
            flash("Name, valid email aur kam se kam 6 characters ka password zaroori hai.", "error")
            return render_template("auth.html", mode="signup")

        try:
            budget = float(budget_raw)
            if budget <= 0:
                budget = 5000.0
        except ValueError:
            budget = 5000.0

        password_hash = generate_password_hash(password)

        try:
            with get_db() as conn:
                conn.execute(
                    """
                    INSERT INTO users (name, email, password_hash, monthly_budget)
                    VALUES (?, ?, ?, ?)
                    """,
                    (name, email, password_hash, budget),
                )
                conn.commit()
            flash("Account ban gaya hai! Ab login karein.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Ye email pehle se registered hai. Kripya login karein.", "error")

    return render_template("auth.html", mode="signup")


@app.route("/login", methods=["GET", "POST"])
def login():
    init_db()
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        with get_db() as conn:
            user = conn.execute(
                "SELECT id, name, email, password_hash FROM users WHERE email = ?",
                (email,),
            ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            flash(f"Welcome back, {user['name']}!", "success")
            return redirect(url_for("dashboard"))

        flash("Galat email ya password hai.", "error")

    return render_template("auth.html", mode="login")


@app.route("/logout")
def logout():
    session.clear()
    flash("Aap successfully logout ho gaye hain.", "success")
    return redirect(url_for("login"))


@app.route("/", methods=["GET", "POST"])
@login_required
def dashboard():
    init_db()
    user_id = session["user_id"]
    current_ym, prev_ym = get_month_keys()

    if request.method == "POST":
        form_type = request.form.get("form_type", "expense")

        if form_type == "budget":
            budget_raw = request.form.get("monthly_budget", "").strip()
            try:
                new_budget = float(budget_raw)
                if new_budget > 0:
                    with get_db() as conn:
                        conn.execute(
                            "UPDATE users SET monthly_budget = ? WHERE id = ?",
                            (new_budget, user_id),
                        )
                        conn.commit()
                    flash("Monthly budget update ho gaya hai.", "success")
            except ValueError:
                flash("Valid budget amount enter karein.", "error")
        else:
            title = request.form.get("title", "").strip()
            category = request.form.get("category", "Food").strip()
            amount_raw = request.form.get("amount", "0").strip()
            selected_month = request.form.get("expense_month", current_ym).strip() or current_ym
            if category not in CATEGORIES:
                category = "Other"

            try:
                amount = float(amount_raw)
                if title and amount > 0:
                    with get_db() as conn:
                        conn.execute(
                            """
                            INSERT INTO expenses (user_id, title, category, amount, expense_month)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (user_id, title, category, amount, selected_month),
                        )
                        conn.commit()
                    flash("Expense add ho gaya hai.", "success")
                else:
                    flash("Item name aur valid amount bharna zaroori hai.", "error")
            except ValueError:
                flash("Amount number mein hona chahiye.", "error")

        return redirect(url_for("dashboard"))

    with get_db() as conn:
        user_row = conn.execute(
            "SELECT monthly_budget FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        expenses = conn.execute(
            """
            SELECT id, title, category, amount, expense_month, created_at
            FROM expenses
            WHERE user_id = ?
            ORDER BY id DESC
            """,
            (user_id,),
        ).fetchall()
        curr_total_row = conn.execute(
            """
            SELECT COALESCE(SUM(amount), 0) AS total
            FROM expenses
            WHERE user_id = ? AND expense_month = ?
            """,
            (user_id, current_ym),
        ).fetchone()
        prev_total_row = conn.execute(
            """
            SELECT COALESCE(SUM(amount), 0) AS total
            FROM expenses
            WHERE user_id = ? AND expense_month = ?
            """,
            (user_id, prev_ym),
        ).fetchone()
        cat_rows = conn.execute(
            """
            SELECT category, COALESCE(SUM(amount), 0) AS cat_total
            FROM expenses
            WHERE user_id = ? AND expense_month = ?
            GROUP BY category
            """,
            (user_id, current_ym),
        ).fetchall()

    budget = float(user_row["monthly_budget"]) if user_row else 5000.0
    current_spent = float(curr_total_row["total"])
    prev_spent = float(prev_total_row["total"])
    remaining = budget - current_spent
    usage_percent = round((current_spent / budget) * 100, 1) if budget > 0 else 0

    diff_amount = current_spent - prev_spent
    if prev_spent > 0:
        diff_percent = round(((current_spent - prev_spent) / prev_spent) * 100, 1)
    else:
        diff_percent = None

    category_totals = {cat: 0.0 for cat in CATEGORIES}
    for row in cat_rows:
        cat_name = row["category"]
        if cat_name in category_totals:
            category_totals[cat_name] = float(row["cat_total"])
        else:
            category_totals["Other"] += float(row["cat_total"])

    return render_template(
        "dashboard.html",
        expenses=expenses,
        categories=CATEGORIES,
        category_totals=category_totals,
        current_ym=current_ym,
        prev_ym=prev_ym,
        current_spent=current_spent,
        prev_spent=prev_spent,
        diff_amount=diff_amount,
        diff_percent=diff_percent,
        budget=budget,
        remaining=remaining,
        usage_percent=usage_percent,
    )


@app.route("/delete/<int:expense_id>", methods=["POST"])
@login_required
def delete_expense(expense_id):
    init_db()
    user_id = session["user_id"]
    with get_db() as conn:
        conn.execute(
            "DELETE FROM expenses WHERE id = ? AND user_id = ?",
            (expense_id, user_id),
        )
        conn.commit()
    flash("Expense delete ho gaya hai.", "success")
    return redirect(url_for("dashboard"))


if __name__ == "__main__":
    init_db()
    app.run(debug=True)    