import os, hmac, time, requests
from flask import Flask, request, jsonify, send_file
from ReQAPI import FreeFireAPI, AES_CBC128, pb_encode, OB56_KEY, OB56_IV, OB_VERSION, UNITY_VERSION, UNITY_USER_AGENT

app = Flask(__name__)
ACCESS_KEY = os.environ.get("ACCESS_KEY", "")

# action -> (game endpoint, protobuf fields)
ACTIONS = {
    "join":   ("RequestJoinClan",     lambda me, t: {1: t}),
    "add":    ("RequestAddingFriend", lambda me, t: {1: me, 2: t, 3: 1}),
    "remove": ("RemoveFriend",        lambda me, t: {1: me, 2: t}),
}

def fail(msg, code=400):
    return jsonify(ok=False, message=msg), code

@app.get("/")
def home():
    return send_file("index.html")

@app.post("/api/<action>")
def run(action):
    d = request.get_json(silent=True) or {}
    if not ACCESS_KEY:
        return fail("Railway te ACCESS_KEY variable set koren", 500)
    if not hmac.compare_digest(str(d.get("key", "")).encode(), ACCESS_KEY.encode()):
        time.sleep(2)
        return fail("Site key vul", 403)
    uid, pw, target = (str(d.get(k, "")).strip() for k in ("uid", "password", "target"))
    if action not in ACTIONS or not uid.isdigit() or not target.isdigit() or not pw or ":" in pw:
        return fail("UID, password ar target ID thik kore din")

    login = FreeFireAPI().get(f"{uid}:{pw}")
    if not isinstance(login, dict) or not login.get("UserAuthToken"):
        return fail("Login hoyni. UID/password check koren")

    endpoint, fields = ACTIONS[action]
    body = AES_CBC128(pb_encode(fields(int(login["UserAccountUID"]), int(target))), OB56_KEY, OB56_IV)
    headers = {
        "Authorization": f"Bearer {login['UserAuthToken']}",
        "Content-Type": "application/x-www-form-urlencoded",
        "ReleaseVersion": OB_VERSION, "User-Agent": UNITY_USER_AGENT,
        "X-GA": "v1 1", "X-Unity-Version": UNITY_VERSION,
    }
    try:
        r = requests.post(f"{login['BaseUrl']}/{endpoint}", data=body, headers=headers, timeout=10, verify=False)
    except requests.RequestException:
        return fail("Game server e connect hoyni", 502)
    if r.status_code != 200:
        return fail(f"Server reject koreche (HTTP {r.status_code}) {r.text[:80]}", 502)
    return jsonify(ok=True, message="Request pathano hoyeche. Game e check koren.")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8080)))
