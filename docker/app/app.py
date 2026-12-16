#!/usr/bin/env python3
"""Palimpsest Retail -- Build Five: Integrations Push. Flask app,
flags substituted in from the environment at startup via
flags/generate_flags.py (copied in alongside this file by the
Dockerfile). Backed by a small SQLite database seeded at startup.

Cumulative design note: flags 1-3 are an UNDOCUMENTED refresher of
ALL TEN of Builds One through Four's bug classes (info disclosure,
IDOR, SQL injection, path traversal, stored XSS, CSRF, clickjacking,
file upload, CORS misconfiguration, business logic flaws) -- same bug
classes, new "integrations" context, never mentioned in this box's
own README/STORY, compressed down even further than Build Four's own
3-flag refresher by reusing Build Four's exact chains and threading
this tier's own new content's discovery path straight through them:

  Flag 1 = info disclosure (an archived integrations changelog) that
           names an unauthenticated object-reference account endpoint
           (IDOR) -- which itself always answers with a blanket
           reflected-Origin, credentials-true CORS misconfiguration,
           regardless of whether the caller is even authenticated.
           Three bug classes, one flag. That same account response is
           also where the SSRF target in flag 4 gets its address and
           auth token from -- the IDOR *is* the SSRF's recon step.

  Flag 2 = SQL injection in the integrations export search (UNION leak
           of a stored file path) chained into the same path-traversal
           download endpoint Build Four used -- except the path it
           leaks now points at a file that only exists because of the
           *other* refreshed bug, file upload: a disguised, non-image
           file that was accepted and stored verbatim by the seller
           image-upload endpoint (same endpoint the XXE in flag 5 now
           also rides through). SQLi, path traversal, and file upload,
           one flag, one chain.

  Flag 3 = stored XSS (product review) whose admin-bot exfiltration
           target is gated behind TWO refreshed bugs stacked on top of
           each other: a business-logic flaw (integration "credits"
           trusted from the client, including negative quantities)
           that must first be abused to make a supplier's credit
           balance non-negative, before a CSRF-able, frameable
           (clickjacking-vulnerable) "verify seller" admin action will
           even flip that supplier to verified. Four bug classes, one
           flag, one chain.

Flags 4-6 are this tier's own new, documented content: SSRF in a
"verify this supplier webhook" feature that is pointed at an
internal-only integrations control-plane (flag 4, discovered via
flag 1's IDOR/info-disclosure chain), XXE in a bulk supplier-catalog
sync that rides through the exact same upload endpoint the refreshed
file-upload bug uses, just a different form field (flag 5), and OS
command injection in a "ping this supplier endpoint" diagnostic tool
that shells out with unsanitized input (flag 6). Flags 7-10 are the
SSH foothold and privesc, same shape as every other box."""
import hmac
import json
import os
import subprocess
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from flask import Flask, Response, abort, jsonify, redirect, render_template, request, send_from_directory
from lxml import etree

sys.path.insert(0, "/opt")
from generate_flags import flag_for  # noqa: E402

CTF_SECRET = os.environ.get("CTF_SECRET")
if not CTF_SECRET:
    print("CTF_SECRET must be set", file=sys.stderr)
    sys.exit(1)


def flag(n: int) -> str:
    return flag_for(n, CTF_SECRET)


ARCHIVE_ROOT = Path("/srv/archive").resolve()
UPLOAD_ROOT = Path("/app/static/uploads").resolve()
DATA_ROOT = Path("/app/data")
DB_PATH = "/app/data/palimpsest.db"

# Fixed per-deployment (same convention every tier has used) -- leaked
# via the info-disclosure -> IDOR refresher chain (flag 1).
ADMIN_TOKEN = "integrations-admin-review-9f2d"
SVC_PASSWORD = os.environ.get("SVC_PASSWORD", "changeme")
# The internal integrations control-plane's auth token -- also leaked
# via the flag 1 IDOR response. The SSRF in flag 4 uses it.
INTERNAL_TOKEN = "intg-ctrl-plane-f81c9a"
INTERNAL_HOST, INTERNAL_PORT = "127.0.0.1", 8600

app = Flask(__name__)

_bot_result = {"value": None}

REAL_IMAGE_MAGIC = (
    b"\x89PNG\r\n\x1a\n",  # PNG
    b"\xff\xd8\xff",  # JPEG
    b"GIF87a",
    b"GIF89a",
)


# --- Internal-only "integrations control-plane" -----------------------
# Bound to loopback only, on a port never published by the Dockerfile
# (only 5000/22 are EXPOSEd) -- reachable from inside this container's
# network namespace (i.e. from the Flask app itself, or over SSH once
# you have a foothold) but never directly from outside it. That's the
# SSRF target for flag 4: the main app's /integrations/verify-webhook
# feature will happily fetch this on your behalf.
class _InternalHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # noqa: D401 -- silence
        return

    def do_GET(self):
        if self.path.startswith("/internal/integrations-status"):
            from urllib.parse import urlparse, parse_qs

            qs = parse_qs(urlparse(self.path).query)
            auth = (qs.get("auth") or [""])[0]
            body = {}
            status = 403
            if auth == INTERNAL_TOKEN:
                status = 200
                body = {
                    "status": "ok",
                    "note": "internal integrations control-plane -- not externally routable",
                    "flag": flag(4),
                }
            else:
                body = {"status": "forbidden"}
            payload = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_response(404)
            self.end_headers()


def _run_internal_server():
    server = ThreadingHTTPServer((INTERNAL_HOST, INTERNAL_PORT), _InternalHandler)
    server.serve_forever()


threading.Thread(target=_run_internal_server, daemon=True).start()


def init_db():
    import sqlite3

    Path("/app/data").mkdir(parents=True, exist_ok=True)
    UPLOAD_ROOT.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS sellers;
        DROP TABLE IF EXISTS products;
        DROP TABLE IF EXISTS reviews;
        DROP TABLE IF EXISTS integration_exports;
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, notes TEXT, email TEXT);
        CREATE TABLE sellers (id INTEGER PRIMARY KEY, name TEXT, verified INTEGER, integration_credits INTEGER, payout_account TEXT);
        CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price TEXT, seller_id INTEGER);
        CREATE TABLE reviews (id INTEGER PRIMARY KEY, product_id INTEGER, author TEXT, body TEXT);
        CREATE TABLE integration_exports (id INTEGER PRIMARY KEY, label TEXT, path TEXT);
        """
    )
    conn.execute(
        "INSERT INTO users VALUES (1, 'shopper88', 'Just a normal marketplace customer account.', 'shopper88@example.com')"
    )
    conn.execute(
        "INSERT INTO users VALUES (?, ?, ?, ?)",
        (
            2,
            "integrations-ops",
            (
                "Internal account, not a real customer. "
                f"admin_token={ADMIN_TOKEN}. "
                f"internal_integrations_token={INTERNAL_TOKEN} (control-plane on "
                f"{INTERNAL_HOST}:{INTERNAL_PORT}, loopback-only). "
                f"SSH ops account: sync_svc / {SVC_PASSWORD}. Flag: {flag(1)}"
            ),
            "ops@palimpsest.example",
        ),
    )
    conn.execute(
        "INSERT INTO sellers VALUES (1, 'Driftwood Supplier Co.', 0, -1, 'acct-driftwood-supplier-2210')"
    )
    conn.execute("INSERT INTO products VALUES (1, 'Driftwood Desk Lamp v5', '29.00', 1)")
    conn.execute("INSERT INTO products VALUES (2, 'Palimpsest Tote Bag v5', '15.00', 1)")
    conn.execute("INSERT INTO products VALUES (3, 'Palimpsest Integrations Partner Badge', '499.00', 1)")
    conn.execute(
        "INSERT INTO integration_exports VALUES (501, 'Q1 supplier catalog icon export (internal)', "
        "'/app/static/uploads/seller_1_catalog-icon.png.html')"
    )
    conn.commit()
    conn.close()


init_db()

# --- Pre-seeded disguised upload: the file-upload refresher's "proof"
# --- that also doubles as flag 2's path-traversal target --------------
# This simulates a prior supplier-icon upload that was accepted
# verbatim despite not actually being an image (same unfixed bug
# class as every prior build's upload feature -- see upload_image()
# below, which is still live and exploitable the same way right now).
(UPLOAD_ROOT / "seller_1_catalog-icon.png.html").write_text(
    "<!doctype html><html><body>supplier catalog icon cache\n"
    f"<!-- integrations-upload-integrity-check: disguised file accepted verbatim, flag: {flag(2)} -->\n"
    "</body></html>\n"
)

# --- XXE target: a local file only reachable by resolving an external
# --- entity through the vulnerable catalog-sync XML parser (flag 5) ---
DATA_ROOT.mkdir(parents=True, exist_ok=True)
(DATA_ROOT / "integration_secrets.txt").write_text(
    f"Supplier integration secrets cache -- not meant to be read directly.\nFlag: {flag(5)}\n"
)

# --- Command-injection target: only reachable by actually injecting a
# --- shell command into the supplier diagnostic ping tool (flag 6) ----
_CMDINJ_DIR = DATA_ROOT / ".diagnostics"
_CMDINJ_DIR.mkdir(parents=True, exist_ok=True)
(_CMDINJ_DIR / "cmdinj_flag.txt").write_text(f"{flag(6)}\n")


def db():
    import sqlite3

    return sqlite3.connect(DB_PATH)


def is_admin(req) -> bool:
    return req.cookies.get("admin_token") == ADMIN_TOKEN


@app.route("/")
def index():
    conn = db()
    products = conn.execute("SELECT id, name, price FROM products").fetchall()
    conn.close()
    return render_template("index.html", products=products)


@app.route("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /archive/\n", mimetype="text/plain")


# --- Undocumented refresher: info disclosure straight into IDOR, with
# --- a blanket CORS misconfiguration on the same response (flag 1) ----
@app.route("/archive/<path:filepath>")
def archive(filepath):
    target = (ARCHIVE_ROOT / filepath).resolve()
    if ARCHIVE_ROOT not in target.parents and target != ARCHIVE_ROOT:
        abort(403)
    if not target.is_file():
        abort(404)
    return target.read_bytes(), 200, {"Content-Type": "text/plain"}


@app.route("/api/integration-account/<int:user_id>")
def integration_account(user_id):
    conn = db()
    row = conn.execute("SELECT id, username, notes, email FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    if row is None:
        abort(404)
    origin = request.headers.get("Origin")
    headers = {"Access-Control-Allow-Credentials": "true"}
    if origin:
        # Reflects whatever Origin is sent, with credentials allowed,
        # on an endpoint that *also* performs no ownership check at
        # all (the IDOR below) -- a blanket misconfiguration applied
        # regardless of whether the caller presented any session at
        # all. Same unfixed bug class as Build Four's seller dashboard.
        headers["Access-Control-Allow-Origin"] = origin
        headers["Vary"] = "Origin"
    # No check that the caller IS this account -- same unfixed bug
    # class as every prior build's unauthenticated object lookups.
    body = {"id": row[0], "username": row[1], "notes": row[2], "email": row[3]}
    return Response(json.dumps(body), status=200, headers=headers, mimetype="application/json")


@app.route("/api/integration-account/<int:user_id>", methods=["OPTIONS"])
def integration_account_preflight(user_id):
    origin = request.headers.get("Origin")
    headers = {
        "Access-Control-Allow-Credentials": "true",
        "Access-Control-Allow-Methods": "GET, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
    }
    if origin:
        headers["Access-Control-Allow-Origin"] = origin
        headers["Vary"] = "Origin"
    return Response("", status=204, headers=headers)


# --- Undocumented refresher: SQLi (leaks a path) chained into path
# --- traversal, pointed at the file-upload refresher's own proof file
# --- (flag 2) -----------------------------------------------------------
@app.route("/search-integrations")
def search_integrations():
    q = request.args.get("q", "")
    conn = db()
    query = f"SELECT id, label, path FROM integration_exports WHERE label LIKE '%{q}%'"
    try:
        rows = conn.execute(query).fetchall()
    except Exception as exc:  # noqa: BLE001
        conn.close()
        return render_template("search.html", q=q, rows=[], error=str(exc)), 400
    conn.close()
    return render_template("search.html", q=q, rows=rows, error=None)


@app.route("/download")
def download():
    filename = request.args.get("file", "")
    if not filename:
        return render_template("download.html")
    # Intended to only serve files inside the integrations exports area
    # -- no sanitization of '..' or absolute paths, same unfixed bug
    # class as every prior build's receipt/invoice download feature.
    target = Path(filename)
    if not target.is_absolute():
        target = (Path("/app/data/exports") / filename).resolve()
    if not target.is_file():
        abort(404)
    return target.read_bytes(), 200, {"Content-Type": "text/plain"}


# --- Undocumented refresher: stored XSS -> CSRF -> clickjacking, gated
# --- behind the business-logic refresher below (flag 3) ----------------
@app.route("/product/<int:product_id>")
def product(product_id):
    conn = db()
    row = conn.execute("SELECT seller_id FROM products WHERE id = ?", (product_id,)).fetchone()
    seller_eligible = False
    if row:
        srow = conn.execute(
            "SELECT verified, integration_credits FROM sellers WHERE id = ?", (row[0],)
        ).fetchone()
        seller_eligible = bool(srow and srow[0] and srow[1] is not None and srow[1] >= 0)
    reviews = conn.execute(
        "SELECT author, body FROM reviews WHERE product_id = ?", (product_id,)
    ).fetchall()
    conn.close()
    admin_secret_div = ""
    # The admin-only secret only renders once the product's seller has
    # BOTH been "verified" (the CSRF + clickjacking bug below) AND has
    # a non-negative integration_credits balance (the business-logic
    # bug in /integrations/credits-adjust) -- two refreshed bugs
    # stacked, chained deliberately: the XSS exfil target does not
    # exist until both have been exploited.
    if is_admin(request) and seller_eligible:
        admin_secret_div = f'<div id="admin-secret" style="display:none">{flag(3)}</div>'
    return render_template(
        "product.html", product_id=product_id, reviews=reviews, admin_secret_div=admin_secret_div
    )


@app.route("/product/<int:product_id>/review", methods=["POST"])
def submit_review(product_id):
    author = request.form.get("author", "anonymous")
    body = request.form.get("body", "")
    conn = db()
    conn.execute(
        "INSERT INTO reviews (product_id, author, body) VALUES (?, ?, ?)", (product_id, author, body)
    )
    conn.commit()
    conn.close()
    return redirect(f"/product/{product_id}")


@app.route("/admin/verify-seller")
def verify_seller():
    if not is_admin(request):
        abort(403)
    seller_id = request.args.get("seller_id", type=int)
    if not seller_id:
        return render_template("verify_seller.html", done=False)
    conn = db()
    conn.execute("UPDATE sellers SET verified = 1 WHERE id = ?", (seller_id,))
    conn.commit()
    conn.close()
    # The bug: a plain state-changing GET, no CSRF token, no
    # Origin/Referer check -- AND (like every response in this app)
    # no X-Frame-Options/CSP frame-ancestors header, so this page is
    # fully frameable too. An attacker's disguised iframe overlay or
    # even a bare <img src> pointed an authenticated admin here
    # accomplishes the exact same "verification" a forged click or
    # request would.
    return render_template("verify_seller.html", done=True, seller_id=seller_id)


@app.route("/admin/run-review-bot", methods=["POST"])
def run_review_bot():
    if not is_admin(request):
        abort(403)
    product_id = request.form.get("product_id", "1")
    url = f"http://127.0.0.1:5000/product/{product_id}"
    try:
        out = subprocess.run(
            ["node", "/opt/bot/run_bot.js", url, ADMIN_TOKEN],
            capture_output=True,
            text=True,
            timeout=15,
        )
        result = out.stdout.strip()
        if result:
            _bot_result["value"] = result
        return {"ok": True, "bot_stderr": out.stderr[-500:]}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}, 500


@app.route("/admin/bot-result")
def bot_result():
    if not is_admin(request):
        abort(403)
    return {"exfiltrated": _bot_result["value"]}


# --- Undocumented refresher: business logic flaw -- integration
# --- "credits" trusted straight from the client, including negative
# --- quantities (flag 3's prerequisite, no flag of its own) -----------
@app.route("/integrations/credits-adjust", methods=["POST"])
def credits_adjust():
    payload = request.get_json(silent=True) or {}
    seller_id = payload.get("seller_id")
    items = payload.get("items", [])
    if not seller_id or not isinstance(items, list) or not items:
        return {"ok": False, "error": "seller_id and items required"}, 400
    delta = 0.0
    for item in items:
        try:
            price = float(item.get("price"))
            qty = float(item.get("qty"))
        except (TypeError, ValueError):
            return {"ok": False, "error": "bad item"}, 400
        # No lookup against any real, server-side integration-fee
        # schedule at all -- the client's own submitted price/qty is
        # trusted outright, so a negative qty (or price) flips the
        # sign of the "fee" and inflates the seller's credit balance
        # arbitrarily. Same unfixed bug class as Build Four's checkout.
        delta += price * qty
    conn = db()
    conn.execute(
        "UPDATE sellers SET integration_credits = COALESCE(integration_credits, 0) + ? WHERE id = ?",
        (delta, seller_id),
    )
    conn.commit()
    row = conn.execute("SELECT integration_credits FROM sellers WHERE id = ?", (seller_id,)).fetchone()
    conn.close()
    return {"ok": True, "integration_credits": row[0] if row else None}


# --- Undocumented refresher: file upload (claimed content-type only)
# --- AND new, documented: XXE in a bulk catalog-sync XML import --
# --- riding the exact same endpoint, a different form field (flags
# --- 5, no flag for the refreshed half -- its proof is pre-seeded
# --- and reached via flag 2's SQLi+traversal chain instead) -----------
ALLOWED_CLAIMED_MIME = {"image/png", "image/jpeg", "image/gif"}


@app.route("/seller/<int:seller_id>/upload-image", methods=["POST"])
def upload_image(seller_id):
    if "catalog" in request.files:
        # --- New: XXE (flag 5) --------------------------------------
        # "Bulk supplier catalog sync": parses attacker-supplied XML
        # with an lxml parser that has DTD loading and entity
        # resolution explicitly turned ON, then reflects the first
        # product's name back in the response. No disabling of
        # external entities anywhere -- a DOCTYPE with a SYSTEM
        # external entity pointed at a local file gets that file's
        # contents spliced straight into the "name" field and echoed
        # back verbatim.
        f = request.files["catalog"]
        data = f.read()
        parser = etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=False, huge_tree=True)
        try:
            tree = etree.fromstring(data, parser=parser)
            name_el = tree.find(".//name")
            synced_name = name_el.text if name_el is not None else None
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"catalog parse failed: {exc}"}, 400
        return {"ok": True, "synced_product_name": synced_name}

    if "image" not in request.files:
        return {"ok": False, "error": "no file field 'image' or 'catalog'"}, 400
    f = request.files["image"]
    filename = os.path.basename(f.filename or "")
    if not filename:
        return {"ok": False, "error": "empty filename"}, 400
    # The only check performed: the attacker-controlled multipart
    # Content-Type header of this part. Real file content is never
    # inspected for the *decision* to accept the upload.
    if f.mimetype not in ALLOWED_CLAIMED_MIME:
        return {"ok": False, "error": f"content-type {f.mimetype!r} not allowed"}, 400
    data = f.read()
    looks_like_real_image = any(data.startswith(magic) for magic in REAL_IMAGE_MAGIC)
    if not looks_like_real_image:
        # Disguised file accepted despite claiming to be an image --
        # that's the vulnerability (no dedicated flag here; the proof
        # that matters is the pre-seeded file flag 2's chain reads).
        marker = "\n<!-- integrations-upload-integrity-check: disguised file accepted verbatim -->\n"
        data = data + marker.encode()
    dest = UPLOAD_ROOT / f"seller_{seller_id}_{filename}"
    dest.write_bytes(data)
    return {"ok": True, "url": f"/uploads/{dest.name}", "claimed_content_type": f.mimetype}


@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    # Served verbatim, with Content-Type inferred from the stored
    # file's own extension -- an uploaded .html is served as live
    # text/html, not forced to text/plain or an attachment download.
    return send_from_directory(UPLOAD_ROOT, filename, as_attachment=False)


@app.route("/integrations")
def integrations_hub():
    return render_template("integrations.html")


# --- New: SSRF (flag 4) --------------------------------------------------
# "Verify this supplier webhook URL" -- fetches whatever URL is handed
# to it, server-side, with no scheme/host allowlist at all, and
# echoes back a preview of the response. Pointed at the internal-only
# control-plane bound to 127.0.0.1:8600 (see _InternalHandler above --
# never published outside this container), with the auth token
# leaked by flag 1's IDOR response, it leaks flag 4.
@app.route("/integrations/verify-webhook", methods=["POST"])
def verify_webhook():
    payload = request.get_json(silent=True) or request.form
    url = (payload.get("url") or "").strip()
    if not url:
        return {"ok": False, "error": "url required"}, 400
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "palimpsest-webhook-verifier/1.0"})
        with urllib.request.urlopen(req, timeout=4) as resp:
            body = resp.read(4096)
        preview = body.decode(errors="replace")
        return {"ok": True, "preview": preview}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}, 502


# --- New: OS command injection (flag 6) -----------------------------------
# "Ping this supplier endpoint" diagnostic -- shells out to the
# system's own `ping`, with the user-supplied host concatenated
# straight into a shell string (shell=True) and no sanitization at
# all. Shell metacharacters (';', '`', '$()', ...) run arbitrary
# commands with the web app's own privileges.
@app.route("/integrations/ping-supplier", methods=["POST"])
def ping_supplier():
    payload = request.get_json(silent=True) or request.form
    host = (payload.get("host") or "").strip()
    if not host:
        return {"ok": False, "error": "host required"}, 400
    try:
        out = subprocess.run(
            f"ping -c 1 -W 2 {host}",
            shell=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        return {"ok": True, "output": (out.stdout + out.stderr)[-4000:]}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}, 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
