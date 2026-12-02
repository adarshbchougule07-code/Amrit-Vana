import base64
import hashlib
import hmac
import json
import math
import os
import posixpath
import secrets
import threading
import time
from http.cookies import CookieError, SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from urllib.parse import parse_qs, unquote, urlsplit


ROOT = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", str(ROOT))).expanduser()
AUTH_FILE = DATA_DIR / ".staff-auth.json"
OWNER_AUTH_FILE = DATA_DIR / ".owner-auth.json"
OPERATIONS_FILE = DATA_DIR / ".restaurant-operations.json"
SESSION_COOKIE = "amrit_vana_staff_session"
SECURE_COOKIE = os.environ.get("COOKIE_SECURE", "").lower() == "true"
STAFF_SESSION_TTL = 8 * 60 * 60
OWNER_SESSION_TTL = 25 * 60 * 60
LOGIN_WINDOW = 5 * 60
MAX_LOGIN_ATTEMPTS = 5
PASSWORD_HASH_ITERATIONS = 600000
DEFAULT_TABLES = [
    {"id": 1, "status": "occupied", "guests": 2, "server": "Jamie", "total": 64, "order": "OT-1043"},
    {"id": 2, "status": "waiting", "guests": 2, "server": "Jamie", "total": 66, "order": "OT-1046"},
    {"id": 3, "status": "available", "guests": 0, "server": "—", "total": 0, "order": "—"},
    {"id": 4, "status": "occupied", "guests": 3, "server": "Morgan", "total": 82, "order": "OT-1048"},
    {"id": 5, "status": "occupied", "guests": 2, "server": "Jamie", "total": 40, "order": "OT-1044"},
    {"id": 6, "status": "reserved", "guests": 0, "server": "—", "total": 0, "order": "6:30 pm booking"},
    {"id": 7, "status": "waiting", "guests": 2, "server": "Morgan", "total": 60, "order": "OT-1047"},
    {"id": 8, "status": "available", "guests": 0, "server": "—", "total": 0, "order": "—"},
    {"id": 9, "status": "occupied", "guests": 2, "server": "Jamie", "total": 26, "order": "OT-1045"},
    {"id": 10, "status": "occupied", "guests": 4, "server": "Morgan", "total": 116, "order": "OT-1041"},
    {"id": 11, "status": "reserved", "guests": 0, "server": "—", "total": 0, "order": "7:00 pm booking"},
    {"id": 12, "status": "occupied", "guests": 3, "server": "Jamie", "total": 72, "order": "OT-1042"},
]


def load_auth(auth_path):
    with auth_path.open("r", encoding="utf-8") as auth_file:
        auth = json.load(auth_file)
    return {
        "username": auth["username"],
        "salt": base64.b64decode(auth["salt"], validate=True),
        "password_hash": base64.b64decode(auth["password_hash"], validate=True),
        "iterations": int(auth["iterations"]),
    }


def load_configured_auth(auth_path, username_variable, password_variable):
    username = os.environ.get(username_variable)
    password = os.environ.get(password_variable)
    if username is None and password is None:
        return load_auth(auth_path)
    if username is None or password is None:
        raise RuntimeError(
            f"Set both {username_variable} and {password_variable}, or neither."
        )
    if not username or len(username) > 128 or len(password) < 12 or len(password) > 128:
        raise RuntimeError(
            f"{username_variable} must be 1-128 characters and "
            f"{password_variable} must be 12-128 characters."
        )

    salt = secrets.token_bytes(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_HASH_ITERATIONS
    )
    return {
        "username": username,
        "salt": salt,
        "password_hash": password_hash,
        "iterations": PASSWORD_HASH_ITERATIONS,
    }


def credentials_match(auth, username, password):
    supplied_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), auth["salt"], auth["iterations"]
    )
    username_matches = hmac.compare_digest(
        username.encode("utf-8"), auth["username"].encode("utf-8")
    )
    password_matches = hmac.compare_digest(supplied_hash, auth["password_hash"])
    return username_matches and password_matches


class RestaurantHandler(SimpleHTTPRequestHandler):
    server_version = "AmritVanaRestaurant/1.0"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def _json_response(self, status, payload, headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _session(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except CookieError:
            return None, None
        morsel = cookie.get(SESSION_COOKIE)
        if morsel is None:
            return None, None

        token = morsel.value
        session = self.server.sessions.get(token)
        if session is None:
            return None, None
        if session["expires"] <= time.time():
            del self.server.sessions[token]
            return None, None
        return token, session

    def _require_staff(self, required_roles=None):
        _, session = self._session()
        if session is None:
            self._json_response(401, {"error": "Sign-in required."})
            return False
        if required_roles and session["role"] not in required_roles:
            self._json_response(403, {"error": "This role cannot perform that action."})
            return False
        return True

    def _read_json_payload(self, max_length=65536):
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            content_length = 0
        if content_length <= 0 or content_length > max_length:
            self._json_response(400, {"error": "Invalid request size."})
            return None
        try:
            payload = json.loads(self.rfile.read(content_length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json_response(400, {"error": "Send valid JSON data."})
            return None
        if not isinstance(payload, dict):
            self._json_response(400, {"error": "Send valid JSON data."})
            return None
        return payload

    def _save_operations(self, operations):
        temporary_file = OPERATIONS_FILE.with_name(OPERATIONS_FILE.name + ".tmp")
        with temporary_file.open("w", encoding="utf-8") as data_file:
            json.dump(operations, data_file, ensure_ascii=False)
        os.replace(temporary_file, OPERATIONS_FILE)

    def _create_order(self):
        payload = self._read_json_payload()
        if payload is None:
            return
        table = payload.get("table")
        name = payload.get("name")
        kind = payload.get("kind", "QR order")
        items = payload.get("items")
        if isinstance(table, bool) or not isinstance(table, int) or not 1 <= table <= 12:
            self._json_response(400, {"error": "Choose a valid table."})
            return
        if name is None:
            name = "Table " + str(table).zfill(2)
        if not isinstance(name, str) or not name.strip() or len(name) > 80:
            self._json_response(400, {"error": "Enter a valid table name."})
            return
        if kind not in ("QR order", "Dine-in"):
            self._json_response(400, {"error": "Choose a valid order type."})
            return
        if not isinstance(items, list) or not items or len(items) > 50:
            self._json_response(400, {"error": "Add at least one valid menu item."})
            return

        normalized_items = []
        total = 0.0
        for item in items:
            if not isinstance(item, dict):
                self._json_response(400, {"error": "Order items must be valid menu items."})
                return
            name = item.get("name")
            quantity = item.get("quantity")
            price = item.get("price")
            station = item.get("station")
            if (
                not isinstance(name, str)
                or not name.strip()
                or len(name) > 120
                or isinstance(quantity, bool)
                or not isinstance(quantity, int)
                or not 1 <= quantity <= 99
                or isinstance(price, bool)
                or not isinstance(price, (int, float))
                or not math.isfinite(price)
                or not 0 <= price <= 100000
                or not isinstance(station, str)
                or len(station) > 32
            ):
                self._json_response(400, {"error": "Order items contain invalid details."})
                return
            total += price * quantity
            normalized_items.append(
                {"name": name.strip(), "quantity": quantity, "station": station}
            )

        with self.server.operations_lock:
            operations = json.loads(json.dumps(self.server.operations))
            order_numbers = [
                int(order["id"][3:])
                for order in operations["orders"]
                if isinstance(order.get("id"), str)
                and order["id"].startswith("OT-")
                and order["id"][3:].isdigit()
            ]
            order_id = "OT-" + str(max([1052] + order_numbers) + 1)
            order = {
                "id": order_id,
                "table": table,
                "name": name.strip(),
                "items": normalized_items,
                "status": "new",
                "time": "just now",
                "total": round(total, 2),
                "kind": kind,
            }
            operations["orders"].insert(0, order)
            floor_table = next(
                (entry for entry in operations["tables"] if entry["id"] == table),
                None,
            )
            if floor_table is None:
                floor_table = {
                    "id": table,
                    "status": "waiting",
                    "guests": 2,
                    "server": "—",
                    "total": round(total, 2),
                    "order": order_id,
                }
                operations["tables"].append(floor_table)
            else:
                floor_table["status"] = "waiting"
                floor_table["guests"] = max(int(floor_table.get("guests", 0)), 2)
                floor_table["total"] = round(float(floor_table.get("total", 0)) + total, 2)
                floor_table["order"] = order_id
            try:
                self._save_operations(operations)
            except OSError:
                self._json_response(500, {"error": "The restaurant could not save this order."})
                return
            self.server.operations = operations
        self._json_response(201, order)

    def _create_request(self):
        payload = self._read_json_payload()
        if payload is None:
            return
        table = payload.get("table")
        request_type = payload.get("type")
        if (
            isinstance(table, bool)
            or not isinstance(table, int)
            or not 1 <= table <= 12
            or request_type not in ("Water", "Napkins", "Bill", "Assistance")
        ):
            self._json_response(400, {"error": "Choose a valid table request."})
            return

        icons = {"Water": "♧", "Napkins": "▤", "Bill": "▤", "Assistance": "♧"}
        with self.server.operations_lock:
            operations = json.loads(json.dumps(self.server.operations))
            request_ids = [
                request["id"]
                for request in operations["requests"]
                if isinstance(request.get("id"), int)
            ]
            request = {
                "id": max(request_ids + [0]) + 1,
                "table": table,
                "type": request_type,
                "icon": icons[request_type],
                "time": "just now",
            }
            operations["requests"].insert(0, request)
            try:
                self._save_operations(operations)
            except OSError:
                self._json_response(500, {"error": "The restaurant could not save this request."})
                return
            self.server.operations = operations
        self._json_response(201, request)

    def _update_order(self, order_id):
        if not self._require_staff(("kitchen", "owner")):
            return
        payload = self._read_json_payload()
        if payload is None:
            return
        status = payload.get("status")
        next_status = {"new": "preparing", "preparing": "ready", "ready": "served"}
        with self.server.operations_lock:
            operations = json.loads(json.dumps(self.server.operations))
            order = next(
                (entry for entry in operations["orders"] if entry["id"] == order_id),
                None,
            )
            if order is None:
                self._json_response(404, {"error": "Order not found."})
                return
            if status != next_status.get(order["status"]):
                self._json_response(409, {"error": "This order has already changed."})
                return
            order["status"] = status
            order["time"] = "just now"
            if status == "served":
                floor_table = next(
                    (entry for entry in operations["tables"] if entry["id"] == order["table"]),
                    None,
                )
                if floor_table is not None:
                    floor_table["status"] = "occupied"
            try:
                self._save_operations(operations)
            except OSError:
                self._json_response(500, {"error": "The restaurant could not save the order update."})
                return
            self.server.operations = operations
        self._json_response(200, order)

    def _update_table(self, table_id):
        if not self._require_staff(("service",)):
            return
        payload = self._read_json_payload()
        if payload is None:
            return
        status = payload.get("status")
        if status not in ("available", "occupied"):
            self._json_response(400, {"error": "Choose a valid table status."})
            return
        with self.server.operations_lock:
            operations = json.loads(json.dumps(self.server.operations))
            floor_table = next(
                (entry for entry in operations["tables"] if entry["id"] == table_id),
                None,
            )
            if floor_table is None:
                floor_table = {"id": table_id}
                operations["tables"].append(floor_table)
            if status == "available":
                floor_table.update(
                    {
                        "status": "available",
                        "guests": 0,
                        "server": "—",
                        "total": 0,
                        "order": "—",
                    }
                )
            else:
                floor_table.update(
                    {
                        "status": "occupied",
                        "guests": 2,
                        "server": "Jamie",
                        "order": "New table",
                    }
                )
            try:
                self._save_operations(operations)
            except OSError:
                self._json_response(500, {"error": "The restaurant could not save the table update."})
                return
            self.server.operations = operations
        self._json_response(200, floor_table)

    def _resolve_request(self, request_id):
        if not self._require_staff(("service",)):
            return
        with self.server.operations_lock:
            operations = json.loads(json.dumps(self.server.operations))
            remaining = [
                request for request in operations["requests"] if request["id"] != request_id
            ]
            if len(remaining) == len(operations["requests"]):
                self._json_response(404, {"error": "Request not found."})
                return
            operations["requests"] = remaining
            try:
                self._save_operations(operations)
            except OSError:
                self._json_response(500, {"error": "The restaurant could not resolve this request."})
                return
            self.server.operations = operations
        self.send_response(204)
        self.end_headers()

    def _reset_operations(self):
        if not self._require_staff(("owner",)):
            return
        payload = self._read_json_payload()
        if payload is None:
            return
        password = payload.get("password")
        if not isinstance(password, str) or not password or len(password) > 128:
            self._json_response(400, {"error": "Enter the owner password to reset restaurant activity."})
            return
        if not credentials_match(self.server.owner_auth, self.server.owner_auth["username"], password):
            self._json_response(401, {"error": "The owner password is incorrect."})
            return

        with self.server.operations_lock:
            reset_version = self.server.operations.get("resetVersion", 0) + 1
            operations = {
                "orders": [],
                "requests": [],
                "tables": [
                    {
                        "id": table["id"],
                        "status": "available",
                        "guests": 0,
                        "server": "—",
                        "total": 0,
                        "order": "—",
                    }
                    for table in DEFAULT_TABLES
                ],
                "resetVersion": reset_version,
            }
            try:
                self._save_operations(operations)
            except OSError:
                self._json_response(500, {"error": "Restaurant activity could not be reset."})
                return
            self.server.operations = operations
        self._json_response(200, {"resetVersion": reset_version})

    def _redirect_to_login(self, role):
        self.send_response(303)
        login_page = "/owner-login.html" if role == "owner" else "/login.html?role=" + role
        self.send_header("Location", login_page)
        self.end_headers()

    def do_GET(self):
        parsed = urlsplit(self.path)
        request_path = unquote(parsed.path)
        normalized_path = posixpath.normpath(request_path).lower()
        path_parts = PurePosixPath(request_path.lstrip("/")).parts

        if normalized_path == "/healthz":
            self._json_response(200, {"status": "ok"})
            return

        if normalized_path == "/":
            requested_role = parse_qs(parsed.query).get("role", [""])[0]
            _, session = self._session()
            if requested_role == "owner":
                destination = "/owner-login.html"
            elif requested_role in ("kitchen", "service"):
                destination = "/" + requested_role + ".html"
            elif requested_role == "customer" or parse_qs(parsed.query).get("table"):
                destination = "/customer.html"
                if parsed.query:
                    destination += "?" + parsed.query
            elif session is not None:
                destination = {
                    "owner": "/index.html",
                    "kitchen": "/kitchen.html",
                    "service": "/service.html",
                }.get(session["role"], "/customer.html")
            else:
                destination = "/owner-login.html"
            self.send_response(303)
            self.send_header("Location", destination)
            self.end_headers()
            return

        if normalized_path == "/api/version":
            with self.server.operations_lock:
                reset_version = self.server.operations["resetVersion"]
            self._json_response(200, {"resetVersion": reset_version})
            return

        if normalized_path == "/api/operations":
            if not self._require_staff():
                return
            with self.server.operations_lock:
                payload = json.loads(json.dumps(self.server.operations))
            self._json_response(200, payload)
            return

        if any(part.startswith(".") for part in path_parts) or normalized_path == "/server.py":
            self.send_error(404)
            return

        if normalized_path == "/owner-login.html":
            _, session = self._session()
            if session is not None:
                destination = {
                    "owner": "/index.html",
                    "kitchen": "/kitchen.html",
                    "service": "/service.html",
                }.get(session["role"])
                if destination:
                    self.send_response(303)
                    self.send_header("Location", destination)
                    self.end_headers()
                    return

        role = None
        if normalized_path == "/kitchen.html":
            role = "kitchen"
        elif normalized_path == "/service.html":
            role = "service"
        elif normalized_path == "/index.html":
            requested_role = parse_qs(parsed.query).get("role", [""])[0]
            if requested_role in ("kitchen", "service"):
                role = requested_role
            elif requested_role != "customer":
                table_values = parse_qs(parsed.query).get("table", [])
                try:
                    table = int(table_values[0]) if len(table_values) == 1 else 0
                except ValueError:
                    table = 0
                if not (not requested_role and 1 <= table <= 12):
                    role = "owner"

        if role:
            _, session = self._session()
            if session is None or session["role"] != role:
                if role != "owner":
                    self._redirect_to_login(role)
                    return
                if session is not None:
                    destination = {
                        "kitchen": "/kitchen.html",
                        "service": "/service.html",
                    }.get(session["role"], "/customer.html")
                else:
                    destination = "/owner-login.html"
                self.send_response(303)
                self.send_header("Location", destination)
                self.end_headers()
                return

        super().do_GET()

    def do_POST(self):
        path = urlsplit(self.path).path.lower()
        if path == "/api/reset":
            self._reset_operations()
            return
        if path == "/api/orders":
            self._create_order()
            return
        if path == "/api/requests":
            self._create_request()
            return
        if path == "/auth/logout":
            token, _ = self._session()
            if token:
                self.server.sessions.pop(token, None)
            self.send_response(204)
            cookie = SESSION_COOKIE + "=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
            if SECURE_COOKIE:
                cookie += "; Secure"
            self.send_header(
                "Set-Cookie",
                cookie,
            )
            self.end_headers()
            return

        if path != "/auth/login":
            self.send_error(404)
            return

        client_ip = self.client_address[0]
        now = time.time()
        attempts = [
            timestamp
            for timestamp in self.server.login_failures.get(client_ip, [])
            if now - timestamp < LOGIN_WINDOW
        ]
        if len(attempts) >= MAX_LOGIN_ATTEMPTS:
            self.server.login_failures[client_ip] = attempts
            self._json_response(
                429,
                {"error": "Too many sign-in attempts. Try again in five minutes."},
                {"Retry-After": str(LOGIN_WINDOW)},
            )
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            if content_length <= 0 or content_length > 4096:
                raise ValueError("Invalid request size.")
            payload = json.loads(self.rfile.read(content_length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
            self._json_response(400, {"error": "Enter a valid username and password."})
            return

        if not isinstance(payload, dict):
            self._json_response(400, {"error": "Enter a valid username and password."})
            return
        role = payload.get("role")
        username = payload.get("username")
        password = payload.get("password")
        if role not in ("kitchen", "service", "owner") or not isinstance(username, str) or not isinstance(password, str):
            self._json_response(400, {"error": "Enter a valid username and password."})
            return
        if not username or not password or len(username) > 128 or len(password) > 128:
            self._json_response(400, {"error": "Enter a valid username and password."})
            return

        auth = self.server.owner_auth if role == "owner" else self.server.staff_auth
        if not credentials_match(auth, username, password):
            attempts.append(now)
            self.server.login_failures[client_ip] = attempts
            self._json_response(401, {"error": "Username or password is incorrect."})
            return

        self.server.login_failures.pop(client_ip, None)
        token = secrets.token_urlsafe(32)
        session_ttl = OWNER_SESSION_TTL if role == "owner" else STAFF_SESSION_TTL
        self.server.sessions[token] = {"role": role, "expires": now + session_ttl}
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        cookie = SESSION_COOKIE + "=" + token + "; HttpOnly; SameSite=Strict; Path=/; Max-Age=" + str(session_ttl)
        if SECURE_COOKIE:
            cookie += "; Secure"
        self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_PATCH(self):
        path = unquote(urlsplit(self.path).path)
        if path.startswith("/api/orders/"):
            self._update_order(path[len("/api/orders/"):])
            return
        if path.startswith("/api/tables/"):
            try:
                table_id = int(path[len("/api/tables/"):])
            except ValueError:
                self._json_response(400, {"error": "Choose a valid table."})
                return
            if not 1 <= table_id <= 12:
                self._json_response(400, {"error": "Choose a valid table."})
                return
            self._update_table(table_id)
            return
        self.send_error(404)

    def do_DELETE(self):
        path = unquote(urlsplit(self.path).path)
        if path.startswith("/api/requests/"):
            try:
                request_id = int(path[len("/api/requests/"):])
            except ValueError:
                self._json_response(400, {"error": "Choose a valid request."})
                return
            self._resolve_request(request_id)
            return
        self.send_error(404)


def load_operations():
    if not OPERATIONS_FILE.exists():
        return {
            "orders": [],
            "requests": [],
            "tables": json.loads(json.dumps(DEFAULT_TABLES)),
            "resetVersion": 0,
        }
    with OPERATIONS_FILE.open("r", encoding="utf-8") as data_file:
        operations = json.load(data_file)
    if (
        not isinstance(operations, dict)
        or not isinstance(operations.get("orders"), list)
        or not isinstance(operations.get("requests"), list)
        or not isinstance(operations.get("tables"), list)
    ):
        raise ValueError("The restaurant operations file has an invalid format.")
    reset_version = operations.get("resetVersion", 0)
    if isinstance(reset_version, bool) or not isinstance(reset_version, int) or reset_version < 0:
        raise ValueError("The restaurant operations reset version is invalid.")
    operations["resetVersion"] = reset_version
    return operations


def main():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    staff_auth = load_configured_auth(
        AUTH_FILE, "STAFF_USERNAME", "STAFF_PASSWORD"
    )
    owner_auth = load_configured_auth(
        OWNER_AUTH_FILE, "OWNER_USERNAME", "OWNER_PASSWORD"
    )
    port = int(os.environ.get("PORT", "8080"))
    if not 1 <= port <= 65535:
        raise ValueError("PORT must be between 1 and 65535.")
    server = ThreadingHTTPServer(("0.0.0.0", port), RestaurantHandler)
    server.sessions = {}
    server.login_failures = {}
    server.staff_auth = staff_auth
    server.owner_auth = owner_auth
    server.operations = load_operations()
    server.operations_lock = threading.Lock()
    print("Amrit & Vana is running on port 8080. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Amrit & Vana.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
