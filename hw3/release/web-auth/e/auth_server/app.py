import secrets, time, uuid
from flask import (
    Flask, request, session, redirect,
    url_for, render_template, jsonify, abort
)

app = Flask(__name__)
app.secret_key = "no-secret-for-you-la"

# --- In‑memory Store ------------------------------------
USERS = {
    "alice": {"password": "alicepw"}, # this password is real
    "bob":   {"password": "no-password-for-you-la"} # this password is fake
}

CLIENTS = {
    "cns-contact": {
        "client_id":     "cns-contact",
        "client_secret": "cns-contact-secret",
    }
}

AUTH_CODES = {}  # code -> {user, client, exp}
TOKENS     = {}  # access_token -> user


# --- Helpers -----------------------------------------------
def issue_code(user, client):
    code = secrets.token_urlsafe(16)
    AUTH_CODES[code] = {
        "user": user,
        "client": client,
        "exp": time.time() + 60  # 1 minute lifetime
    }
    return code


def issue_token(user):
    token = secrets.token_urlsafe(24)
    TOKENS[token] = {"user": user, "iat": int(time.time())}
    return token


# --- Routes ------------------------------------------------
@app.route("/")
def index():
    return "CNS-Contact"


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form["username"]
        p = request.form["password"]
        if u in USERS and USERS[u]["password"] == p:
            session["user"] = u
            return redirect(request.args.get("next", "/"))
        return render_template("login.html", error="Bad creds")
    return render_template("login.html", error=None)


@app.route("/authorize")
def authorize():
    user = session.get("user")
    client_id     = request.args.get("client_id")
    redirect_uri  = request.args.get("redirect_uri")
    response_type = request.args.get("response_type")

    if client_id not in CLIENTS or response_type != "code":
        abort(400, "invalid_request")

    if not user:
        nxt = url_for("authorize", **request.args)
        return redirect(url_for("login", next=nxt))

    code = issue_code(user, client_id)

    sep = "&" if "?" in redirect_uri else "?"
    return redirect(f"{redirect_uri}{sep}code={code}")


@app.route("/token", methods=["POST"])
def token():
    client_id     = request.form.get("client_id")
    client_secret = request.form.get("client_secret")
    code          = request.form.get("code")
    redirect_uri  = request.form.get("redirect_uri")

    if not client_id or not code:
        abort(400, "invalid_request")

    if client_id not in CLIENTS:
        abort(400, "invalid_client")

    if CLIENTS[client_id]["client_secret"] != client_secret:
        abort(401, "invalid_client")

    c = AUTH_CODES.get(code)
    if not c or c["client"] != client_id or c["exp"] < time.time():
        print(f"invalid code: {code}")
        abort(400, "invalid_grant")

    token = issue_token(c["user"])
    AUTH_CODES.pop(code, None)

    return jsonify(
        access_token=token,
        token_type="bearer",
        expires_in=3600
    )


@app.route("/api/userinfo")
def userinfo():
    auth = request.headers.get("Authorization", "")
    if not auth.lower().startswith("bearer "):
        abort(401)
    token = auth.split()[1]
    tdata = TOKENS.get(token)
    if not tdata:
        abort(401)

    return jsonify({"user": tdata["user"]})


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=False)
