import os, requests, secrets
from flask import (
    Flask, session, redirect, request,
    url_for, render_template, abort
)

AUTH_SERVER_URL = os.environ.get("AUTH_SERVER_URL", "http://cns.csie.org:17600")
AUTH_SERVER_INTERNAL_URL = os.environ.get("AUTH_SERVER_INTERNAL_URL", "http://cns.csie.org:17600")

CLIENT_ID     = "cns-contact"
CLIENT_SECRET = "cns-contact-secret"
REDIRECT_URI  = "http://cns.csie.org:17601/callback"

app = Flask(__name__)
app.secret_key = "no-secret-for-you-la"

USER_FLAGS = {
    "bob": "No flag for you la",
}

@app.route("/")
def index():
    user = session.get("user")
    return render_template("index.html", user=user)


# ──────────────────────────────────────────────────────────────
# Login → *NO state parameter* (!! bug)
@app.route("/login")
def login():
    auth_url = (
        f"{AUTH_SERVER_URL}/authorize"
        f"?response_type=code"
        f"&client_id={CLIENT_ID}"
        f"&redirect_uri={REDIRECT_URI}"
    )
    return redirect(auth_url)


# OAuth callback
@app.route("/callback")
def callback():
    code = request.args.get("code")
    if not code:
        abort(400)

    # exchange code for token
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "redirect_uri": REDIRECT_URI
    }
    r = requests.post(f"{AUTH_SERVER_INTERNAL_URL}/token", data=data, timeout=5)
    if r.status_code != 200:
        abort(r.status_code)

    token = r.json()["access_token"]
    # ask for userinfo
    ui = requests.get(
        f"{AUTH_SERVER_INTERNAL_URL}/api/userinfo",
        headers={"Authorization": f"Bearer {token}"},
        timeout=5
    ).json()

    # store token & user, then look up the flag locally
    session["token"] = token
    session["user"]  = ui["user"]
    session["flag"]  = USER_FLAGS.get(ui["user"])
    return redirect(url_for("profile"))


@app.route("/profile")
def profile():
    if "user" not in session:
        return redirect("/")
    return render_template("profile.html",
                           user=session["user"],
                           flag=session.get("flag"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8001, debug=False)
