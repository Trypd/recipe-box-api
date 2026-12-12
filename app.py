"""Recipe Box API — BE104 course skeleton.

A working Flask + SQLite CRUD API for recipes. It stores data perfectly —
and it trusts everyone. There is no authentication and no authorization yet.
That is the point: you will add both, lesson by lesson, in Units 2 and 3.
"""

import os
import sqlite3
from datetime import datetime, timedelta, timezone

import jwt
from dotenv import load_dotenv
from jwt import ExpiredSignatureError, InvalidTokenError
from flask import Flask, g, jsonify, request
from security import hash_password, verify_password

load_dotenv()

DATABASE = "recipes.db"

app = Flask(__name__)
app.config["JWT_SECRET"] = os.environ["JWT_SECRET"]


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def recipe_to_dict(row):
    return {
        "id": row["id"],
        "title": row["title"],
        "ingredients": row["ingredients"],
        "instructions": row["instructions"],
        "is_public": bool(row["is_public"]),
    }


@app.get("/")
def hello():
    return jsonify({"message": "Recipe Box API", "recipes": "/recipes"})


@app.get("/recipes")
def list_recipes():
    rows = get_db().execute("SELECT * FROM recipes ORDER BY id").fetchall()
    return jsonify([recipe_to_dict(r) for r in rows])


@app.get("/recipes/<int:recipe_id>")
def get_recipe(recipe_id):
    db = get_db()
    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    if row is None:
        return jsonify({"error": "recipe not found"}), 404
    if row["is_public"]:
        return jsonify(recipe_to_dict(row))

    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "invalid or missing token"}), 401
    token = auth_header.split(" ", 1)[1]
    try:
        payload = jwt.decode(token, app.config["JWT_SECRET"], algorithms=["HS256"])
    except ExpiredSignatureError:
        return jsonify({"error": "token expired"}), 401
    except InvalidTokenError:
        return jsonify({"error": "invalid or missing token"}), 401
    request.identity = payload

    if row["owner_id"] != request.identity["sub"]:
        return jsonify({"error": "forbidden: not the owner"}), 403
    return jsonify(recipe_to_dict(row))


@app.post("/recipes")
def create_recipe():
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "invalid or missing token"}), 401

    token = auth_header.split(" ", 1)[1]
    try:
        payload = jwt.decode(
            token,
            app.config["JWT_SECRET"],
            algorithms=["HS256"],
        )
    except ExpiredSignatureError:
        return jsonify({"error": "token expired"}), 401
    except InvalidTokenError:
        return jsonify({"error": "invalid or missing token"}), 401

    request.identity = payload
    data = request.get_json(silent=True)
    if not data or not data.get("title") or not data.get("ingredients"):
        return jsonify({"error": "title and ingredients are required"}), 400
    user_id = request.identity["sub"]
    db = get_db()
    try:
        cur = db.execute(
            "INSERT INTO recipes (title, ingredients, instructions, is_public, owner_id)"
            " VALUES (?, ?, ?, ?, ?)",
            (
                data["title"],
                data["ingredients"],
                data.get("instructions", ""),
                1 if data.get("is_public", True) else 0,
                user_id,
            ),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409
    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (cur.lastrowid,)
    ).fetchone()
    response = recipe_to_dict(row)
    response["created_by"] = user_id
    return jsonify(response), 201


@app.patch("/recipes/<int:recipe_id>")
def update_recipe(recipe_id):
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "invalid or missing token"}), 401
    token = auth_header.split(" ", 1)[1]
    try:
        payload = jwt.decode(token, app.config["JWT_SECRET"], algorithms=["HS256"])
    except ExpiredSignatureError:
        return jsonify({"error": "token expired"}), 401
    except InvalidTokenError:
        return jsonify({"error": "invalid or missing token"}), 401
    request.identity = payload
    user_id = request.identity["sub"]
    role = request.identity.get("role", "user")
    db = get_db()
    row = db.execute(
        "SELECT id, owner_id FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    if row is None:
        return jsonify({"error": "recipe not found"}), 404
    if row["owner_id"] != user_id and role != "admin":
        return jsonify({"error": "forbidden: not the owner or admin"}), 403

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "a JSON body is required"}), 400
    fields, values = [], []
    for column in ("title", "ingredients", "instructions"):
        if column in data:
            fields.append(f"{column} = ?")
            values.append(data[column])
    if "is_public" in data:
        fields.append("is_public = ?")
        values.append(1 if data["is_public"] else 0)
    if not fields:
        return jsonify({"error": "nothing to update"}), 400
    values.append(recipe_id)
    db = get_db()
    try:
        cur = db.execute(
            f"UPDATE recipes SET {', '.join(fields)} WHERE id = ?", values
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409
    if cur.rowcount == 0:
        return jsonify({"error": "recipe not found"}), 404
    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    return jsonify(recipe_to_dict(row))


@app.delete("/recipes/<int:recipe_id>")
def delete_recipe(recipe_id):
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "invalid or missing token"}), 401
    token = auth_header.split(" ", 1)[1]
    try:
        payload = jwt.decode(token, app.config["JWT_SECRET"], algorithms=["HS256"])
    except ExpiredSignatureError:
        return jsonify({"error": "token expired"}), 401
    except InvalidTokenError:
        return jsonify({"error": "invalid or missing token"}), 401
    request.identity = payload

    db = get_db()
    user_id = request.identity["sub"]
    role = request.identity.get("role", "user")
    row = db.execute(
        "SELECT id, owner_id FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    if row is None:
        return jsonify({"error": "recipe not found"}), 404
    if row["owner_id"] != user_id and role != "admin":
        return jsonify({"error": "forbidden: not the owner or admin"}), 403

    db.execute("DELETE FROM recipes WHERE id = ?", (recipe_id,))
    db.commit()
    return "", 204


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json() or {}

    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip()
    password = (data.get("password") or "").strip()

    if not username or not email or not password:
        return {"error": "username, email, and password are required"}, 400

    password_hash = hash_password(password)
    db = get_db()
    try:
        cursor = db.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            (username, email, password_hash),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return {"error": "username or email already exists"}, 409

    return {
        "id": cursor.lastrowid,
        "username": username,
        "email": email,
    }, 201


@app.post("/login")
def login():
    data = request.get_json() or {}
    username = (data.get("username") or "").strip()
    password = (data.get("password") or "").strip()

    if not username or not password:
        return {"error": "username and password are required"}, 400

    row = get_db().execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()
    if row is not None and verify_password(row["password_hash"], password):
        payload = {
            "sub": str(row["id"]),
            "username": row["username"],
            "role": row["role"],
            "exp": datetime.now(timezone.utc) + timedelta(hours=1),
        }
        token = jwt.encode(payload, app.config["JWT_SECRET"], algorithm="HS256")
        return {"token": token}

    return {"error": "invalid credentials"}, 401


if __name__ == "__main__":
    app.run(debug=True)
