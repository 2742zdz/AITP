# E2E mock of Google's token endpoint: authorization_code -> a mock refresh
# token; refresh_token -> a fresh access token. Logs grants, field names,
# lengths and whether the refresh token is the mock's; never a value.
import json, time
from mitmproxy import http
LOG = "/logs/token-endpoint.log"
MOCK_RT = "1//0gMOCKREFRESHTOKEN-e2e-" + "x" * 60
def log(*a):
    with open(LOG, "a") as f: f.write(time.strftime("%H:%M:%S ") + " ".join(map(str, a)) + "\n")
def request(flow: http.HTTPFlow):
    r = flow.request
    if r.pretty_host != "oauth2.googleapis.com":
        log("UNEXPECTED_INTERCEPT", r.pretty_host); flow.response = http.Response.make(502, b"", {}); return
    try:
        form = {k: v for k, v in r.urlencoded_form.items(multi=True)}
    except Exception as e:
        form = {}
    grant = form.get("grant_type", "")
    rt = form.get("refresh_token", "")
    log("TOKEN", r.method, r.path, "grant=%s" % grant, "fields=%s" % sorted(form.keys()),
        "rt_len=%d" % len(rt), "rt_is_mock=%s" % (rt == MOCK_RT),
        "client_id_len=%d" % len(form.get("client_id", "")), "ua=%s" % r.headers.get("user-agent", "")[:40])
    scope = form.get("scope", "")
    body = {"access_token": "ya29.mock-access-%d" % int(time.time()), "expires_in": 3599, "token_type": "Bearer"}
    if scope: body["scope"] = scope
    if grant == "authorization_code":
        body["refresh_token"] = MOCK_RT
        body["scope"] = "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/cloud-platform"
    elif grant == "refresh_token" and rt != MOCK_RT:
        flow.response = http.Response.make(400, json.dumps({"error": "invalid_grant"}).encode(), {"content-type": "application/json"})
        log("  -> 400 invalid_grant (not the mock token)"); return
    flow.response = http.Response.make(200, json.dumps(body).encode(), {"content-type": "application/json"})
    log("  -> 200", grant)
