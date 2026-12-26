import sqlite3
import hmac
import secrets
import time
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


PROJECT_DIR = Path(__file__).resolve().parent.parent
DATABASE_PATH = Path(__file__).resolve().parent / "contact_messages.db"
ADMIN_USERNAME = "akshaya"
ADMIN_PASSWORD_SALT = "6f8b7a3e1c5d9f204812ab66"
ADMIN_PASSWORD_HASH = "4808614a51dcb449ab03deed1b26c908c6e60791aaf4f9403f3b023394750462"
SESSIONS = {}


def init_database():
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS contact_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                message TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS admin_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_salt TEXT NOT NULL,
                password_hash TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            INSERT OR IGNORE INTO admin_users (username, password_salt, password_hash)
            VALUES (?, ?, ?)
            """,
            (ADMIN_USERNAME, ADMIN_PASSWORD_SALT, ADMIN_PASSWORD_HASH),
        )


def save_message(name, email, message):
    with sqlite3.connect(DATABASE_PATH) as connection:
        connection.execute(
            "INSERT INTO contact_messages (name, email, message) VALUES (?, ?, ?)",
            (name, email, message),
        )


def verify_admin_password(username, password):
    with sqlite3.connect(DATABASE_PATH) as connection:
        row = connection.execute(
            "SELECT password_salt, password_hash FROM admin_users WHERE username = ?",
            (username,),
        ).fetchone()

    if not row:
        return False

    salt = bytes.fromhex(row[0])
    expected = bytes.fromhex(row[1])
    import hashlib
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200000)
    return hmac.compare_digest(actual, expected)


def get_session(cookie_header):
    if not cookie_header:
        return None

    cookies = {}
    for item in cookie_header.split(";"):
        if "=" in item:
            key, value = item.strip().split("=", 1)
            cookies[key] = value

    session_id = cookies.get("admin_session")
    session = SESSIONS.get(session_id)
    if not session:
        return None
    if session["expires"] < time.time():
        SESSIONS.pop(session_id, None)
        return None
    return session


def render_admin_page(content):
    template = (PROJECT_DIR / "admin.html").read_text(encoding="utf-8")
    return template.replace("{{ADMIN_CONTENT}}", content).encode("utf-8")


class ContactHandler(BaseHTTPRequestHandler):
    def send_file(self, path, status=200):
        try:
            content = path.read_bytes()
        except (FileNotFoundError, IsADirectoryError):
            self.send_error(404)
            return

        content_type = "text/html; charset=utf-8"
        if path.suffix == ".css":
            content_type = "text/css; charset=utf-8"

        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def send_html_bytes(self, content, status=200, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        if headers:
            for key, value in headers:
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(content)

    def send_redirect(self, location):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def do_GET(self):
        route = urlparse(self.path)

        if route.path == "/" or route.path == "/index.html":
            self.send_file(PROJECT_DIR / "index.html")
            return

        if route.path in {"/contact-me.html", "/styles.css"}:
            self.send_file(PROJECT_DIR / route.path.lstrip("/"))
            return

        if route.path in {
            "/about-me.html",
            "/student-details.html",
            "/hello-welcome.html",
        }:
            self.send_file(PROJECT_DIR / route.path.lstrip("/"))
            return

        if route.path == "/admin" or route.path == "/admin/":
            session = get_session(self.headers.get("Cookie"))
            if not session:
                content = """
                  <header class="admin-header">
                    <h1>Admin Login</h1>
                  </header>
                  <form class="admin-form" action="/admin/login" method="post">
                    <label>Username
                      <input type="text" name="username" autocomplete="username" required>
                    </label>
                    <label>Password
                      <input type="password" name="password" autocomplete="current-password" required>
                    </label>
                    <button type="submit">Login</button>
                  </form>
                """
                if route.query == "error=invalid":
                    content = content.replace(
                        "<header ",
                        '<p class="admin-error" role="alert">Invalid username or password.</p><header ',
                    )
                self.send_html_bytes(render_admin_page(content))
                return

            with sqlite3.connect(DATABASE_PATH) as connection:
                messages = connection.execute(
                    "SELECT id, name, email, message, created_at FROM contact_messages ORDER BY id DESC"
                ).fetchall()

            rows = []
            for message_id, name, email, message, created_at in messages:
                rows.append(
                    f"""
                    <tr>
                      <td>{message_id}</td>
                      <td>{escape(name)}</td>
                      <td>{escape(email)}</td>
                      <td>{escape(created_at)}</td>
                      <td class="admin-actions">
                        <a class="admin-button" href="/admin/view?id={message_id}">View</a>
                        <form action="/admin/delete" method="post"
                              onsubmit="return confirm('Delete this message?');">
                          <input type="hidden" name="id" value="{message_id}">
                          <input type="hidden" name="csrf" value="{escape(session['csrf'])}">
                          <button class="admin-button admin-delete" type="submit">Delete</button>
                        </form>
                      </td>
                    </tr>
                    """
                )

            table_body = "".join(rows) or '<tr><td colspan="5">No messages found.</td></tr>'
            content = f"""
              <header class="admin-header">
                <div>
                  <p class="eyebrow">Administration</p>
                  <h1>Contact Messages</h1>
                </div>
                <form action="/admin/logout" method="post">
                  <input type="hidden" name="csrf" value="{escape(session['csrf'])}">
                  <button type="submit">Logout</button>
                </form>
              </header>
              <div class="admin-table-wrap">
                <table class="admin-table">
                  <thead>
                    <tr><th>ID</th><th>Name</th><th>Email</th><th>Created</th><th>Actions</th></tr>
                  </thead>
                  <tbody>{table_body}</tbody>
                </table>
              </div>
            """
            self.send_html_bytes(render_admin_page(content))
            return

        if route.path == "/admin/view":
            session = get_session(self.headers.get("Cookie"))
            if not session:
                self.send_redirect("/admin")
                return

            message_id = parse_qs(route.query).get("id", [""])[0]
            with sqlite3.connect(DATABASE_PATH) as connection:
                row = connection.execute(
                    "SELECT id, name, email, message, created_at FROM contact_messages WHERE id = ?",
                    (message_id,),
                ).fetchone()

            if not row:
                self.send_error(404)
                return

            message_id, name, email, message, created_at = row
            content = f"""
              <header class="admin-header">
                <h1>Message #{message_id}</h1>
                <a class="admin-button" href="/admin">Back</a>
              </header>
              <dl class="message-details">
                <dt>Name</dt><dd>{escape(name)}</dd>
                <dt>Email</dt><dd>{escape(email)}</dd>
                <dt>Created</dt><dd>{escape(created_at)}</dd>
                <dt>Message</dt><dd>{escape(message)}</dd>
              </dl>
            """
            self.send_html_bytes(render_admin_page(content))
            return

        self.send_error(404)

    def do_POST(self):
        route = urlparse(self.path)
        content_length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(content_length).decode("utf-8")
        fields = parse_qs(body)

        if route.path == "/admin/login":
            username = fields.get("username", [""])[0].strip()
            password = fields.get("password", [""])[0]
            if not verify_admin_password(username, password):
                self.send_redirect("/admin?error=invalid")
                return

            session_id = secrets.token_urlsafe(32)
            SESSIONS[session_id] = {
                "username": username,
                "csrf": secrets.token_urlsafe(32),
                "expires": time.time() + 7200,
            }
            self.send_response(303)
            self.send_header("Location", "/admin")
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Set-Cookie",
                f"admin_session={session_id}; HttpOnly; SameSite=Strict; Path=/; Max-Age=7200",
            )
            self.end_headers()
            return

        if route.path == "/contact":
            name = fields.get("name", [""])[0].strip()
            email = fields.get("email", [""])[0].strip()
            message = fields.get("message", [""])[0].strip()

            if not name or not email or not message:
                self.send_response(400)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"Name, email, and message are required.")
                return

            save_message(name, email, message)
            self.send_redirect("/contact-me.html?status=success")
            return

        session = get_session(self.headers.get("Cookie"))
        if not session:
            self.send_redirect("/admin")
            return

        csrf = fields.get("csrf", [""])[0]
        if not hmac.compare_digest(csrf, session["csrf"]):
            self.send_error(403)
            return

        if route.path == "/admin/logout":
            cookies = {}
            if self.headers.get("Cookie"):
                for item in self.headers["Cookie"].split(";"):
                    if "=" in item:
                        key, value = item.strip().split("=", 1)
                        cookies[key] = value
            SESSIONS.pop(cookies.get("admin_session"), None)
            self.send_response(303)
            self.send_header("Location", "/admin")
            self.send_header(
                "Set-Cookie",
                "admin_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
            )
            self.end_headers()
            return

        if route.path == "/admin/delete":
            message_id = fields.get("id", [""])[0]
            if message_id.isdigit():
                with sqlite3.connect(DATABASE_PATH) as connection:
                    connection.execute(
                        "DELETE FROM contact_messages WHERE id = ?",
                        (message_id,),
                    )
            self.send_redirect("/admin")
            return

        if route.path != "/contact":
            self.send_error(404)
            return


if __name__ == "__main__":
    init_database()
    server = ThreadingHTTPServer(("127.0.0.1", 8000), ContactHandler)
    print("Contact backend running at http://127.0.0.1:8000")
    print(f"SQLite database: {DATABASE_PATH}")
    server.serve_forever()