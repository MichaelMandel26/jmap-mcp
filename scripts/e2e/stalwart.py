#!/usr/bin/env python3
"""Start a disposable Stalwart, bootstrap it, create a user and seed messages. Prints JSON."""
import base64, json, os, secrets, ssl, subprocess, sys, time, urllib.request

IMAGE = os.environ.get("STALWART_IMAGE", "ghcr.io/stalwartlabs/stalwart:v1.3.2")
NAME = "jmap-rmcp-test"
HOST, DOMAIN = "mail.example.test", "example.test"
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))

def sh(*a):
    return subprocess.run(a, check=True, capture_output=True, text=True).stdout.strip()

def port(p):
    return sh("docker", "port", NAME, p).splitlines()[0]

def req(url, user, pw, body=None, ctype="application/json", raw=False):
    data = body if raw else (json.dumps(body).encode() if body is not None else None)
    r = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET")
    r.add_header("Authorization", "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode())
    if data is not None:
        r.add_header("Content-Type", ctype)
    with opener.open(r, timeout=20) as resp:
        return json.loads(resp.read())

def jmap(base, user, pw, calls):
    return req(base + "/jmap", user, pw, {"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:stalwart:jmap"], "methodCalls": calls})["methodResponses"]

def wait(f):
    end = time.time() + 120
    while True:
        try:
            return f()
        except Exception as e:
            if time.time() > end:
                raise
            time.sleep(1)

subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
boot = secrets.token_urlsafe(12)
sh("docker", "run", "-d", "--name", NAME, "-e", f"STALWART_RECOVERY_ADMIN=admin:{boot}", "-p", "127.0.0.1:443:443", "-p", "127.0.0.1::8080", "-p", "127.0.0.1::25", IMAGE)
b = "http://" + port("8080")
res = wait(lambda: jmap(b, "admin", boot, [["x:Bootstrap/set", {"update": {"singleton": {"defaultHostname": HOST, "defaultDomain": DOMAIN, "requestTlsCertificate": False, "generateDkimKeys": False}}}, "0"]]))
upd = res[0][1]["updated"]["singleton"]
admin_user, admin_pass = upd["username"], upd["secret"]
sh("docker", "restart", NAME)
addr = wait(lambda: port("443"))
base = "https://" + addr
wait(lambda: opener.open(base + "/.well-known/oauth-authorization-server", timeout=5).read())
# Test mail comes from domains whose DMARC policy it fails: as spam it would not be news to whats_new.
jmap(base, admin_user, admin_pass, [["x:SpamSettings/set", {"update": {"singleton": {"enable": False}}}, "s"],
                                    ["x:Action/set", {"create": {"r": {"@type": "ReloadSettings"}}}, "r"]])
doms = jmap(base, admin_user, admin_pass, [["x:Domain/query", {}, "d"]])[0][1]["ids"]
user, pw = "alice", secrets.token_urlsafe(12)
r = jmap(base, admin_user, admin_pass, [["x:Account/set", {"create": {"u": {"@type": "User", "name": user, "domainId": doms[0],
    "credentials": {"0": {"@type": "Password", "secret": pw}}, "roles": {"@type": "User"}}}}, "a"]])
assert "created" in r[0][1] and r[0][1]["created"], r
email = f"{user}@{DOMAIN}"
r = jmap(base, admin_user, admin_pass, [["x:Account/set", {"create": {"u": {"@type": "User", "name": "bob", "domainId": doms[0],
    "credentials": {"0": {"@type": "Password", "secret": pw}}, "roles": {"@type": "User"}}}}, "a"]])

sess = wait(lambda: req(base + "/jmap/session", email, pw))
acct = sess["primaryAccounts"]["urn:ietf:params:jmap:mail"]
mbs = jmap(base, email, pw, [["Mailbox/get", {"accountId": acct}, "m"]])[0][1]["list"]
inbox = next(m["id"] for m in mbs if m["role"] == "inbox")
msgs = [
"""From: Carol Example <carol@example.org>
To: alice@example.test
Subject: Quarterly report
Date: Mon, 07 Dec 2026 09:00:00 +0000
Message-ID: <q1@example.org>
Content-Type: text/plain; charset=utf-8

Hi Alice,

Please find the quarterly numbers below. Revenue is up 12%.

Carol
""",
"""From: Dave <dave@example.org>
To: alice@example.test
Subject: Lunch on Friday?
Date: Tue, 08 Dec 2026 11:30:00 +0000
Message-ID: <l1@example.org>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b1"

--b1
Content-Type: text/html; charset=utf-8

<p>Are you free for <b>lunch</b> on Friday?</p>
--b1
Content-Type: text/plain; name="menu.txt"
Content-Disposition: attachment; filename="menu.txt"

Soup of the day, salad, bread.
--b1--
""",
]
imports = {}
for i, m in enumerate(msgs):
    up = req(f"{base}/jmap/upload/{acct}/", email, pw, m.replace("\n", "\r\n").encode(), "message/rfc822", raw=True)
    imports[str(i)] = {"blobId": up["blobId"], "mailboxIds": {inbox: True}, "keywords": {}}
r = jmap(base, email, pw, [["Email/import", {"accountId": acct, "emails": imports}, "i"]])
assert len(r[0][1].get("created", {})) == len(msgs), r
print(json.dumps({"base": base, "addr": addr, "smtp": port("25"), "email": email, "password": pw, "admin_user": admin_user, "admin_pass": admin_pass}))
