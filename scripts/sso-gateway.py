"""Simulated Cisco single sign-on ("external browser" SAML) in front of ocserv.

ocserv cannot do SAML, so this speaks the login part of the AnyConnect protocol
itself. When the browser login is complete it logs in to ocserv with a password and
hands that session to the client. The tunnel is then relayed to ocserv unchanged.

It follows what OpenConnect 9 sends and expects, not a real Cisco gateway, so it
proves the client's side of the exchange only. Test use only: it lets anybody in.

Paths a browser sees:

    /saml/login?s=ID    the login page; redirects to http://localhost:29786/...
    /saml/done          the page shown when the login has finished

Addresses a client can use:

    /                   log in with the user's own browser
    /embedded           log in with a browser that is part of the client
    /hostcheck          run a program from the gateway first
"""

import argparse
import base64
import os
import re
import secrets
import socket
import ssl
import struct
import threading
from urllib.parse import parse_qs, quote, urlsplit

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ADDRESS = ("192.0.2.2", 443)
OCSERV = ("192.0.2.1", 443)
USER, PASSWORD = "alice", "alice-pässwörd"

# session id -> {"dh": client key, "signing": client key, "token": expected answer}
sessions = {}
# webvpn cookie -> the signing key of the client that logged in
owners = {}
arguments = None


def log(*words):
    print(*words, flush=True)


class Request:
    def __init__(self, stream):
        self.line = stream.readline().decode("latin-1").strip()
        self.method, self.path = (self.line.split(" ") + ["", ""])[:2]
        self.raw = self.line.encode("latin-1") + b"\r\n"
        self.headers = {}
        while (line := stream.readline()) not in (b"\r\n", b"\n", b""):
            self.raw += line
            name, _, value = line.decode("latin-1").partition(":")
            self.headers[name.strip().lower()] = value.strip()
        self.raw += b"\r\n"
        self.body = stream.read(int(self.headers.get("content-length", 0))).decode()


def reply(connection, status, body="", headers=(), content_type="text/xml"):
    body = body.encode()
    head = [f"HTTP/1.1 {status}", f"Content-Type: {content_type}", f"Content-Length: {len(body)}"]
    head += [f"{name}: {value}" for name, value in headers]
    connection.sendall("\r\n".join(head).encode() + b"\r\n\r\n" + body)


def encrypt_token(client_key, token):
    """The envelope Cisco uses: ECDH, HKDF and AES-GCM with a 12-byte tag."""
    ours = ec.generate_private_key(ec.SECP256R1())
    theirs = serialization.load_der_public_key(base64.b64decode(client_key))
    shared = ours.exchange(ec.ECDH(), theirs)
    key = HKDF(hashes.SHA256(), 32, salt=None, info=b"AC_ECIES").derive(shared)
    iv = os.urandom(12)
    encryptor = Cipher(algorithms.AES(key), modes.GCM(iv)).encryptor()
    ciphertext = encryptor.update(token.encode()) + encryptor.finalize()
    public = ours.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    fields = [(1, public), (2, encryptor.tag[:12]), (3, ciphertext), (4, iv)]
    blob = b"\x00\x01" + b"".join(struct.pack(">HH", t, len(v)) + v for t, v in fields)
    return base64.b64encode(blob).decode()


def ocserv_connection():
    context = ssl.create_default_context(cafile=arguments.ca)
    raw = socket.create_connection(OCSERV)
    return context.wrap_socket(raw, server_hostname="vpn.test")


def ocserv_login():
    """Logs in to ocserv as a client would and returns the session cookie."""
    with ocserv_connection() as connection:
        stream = connection.makefile("rb")
        cookies = {}
        start = '<config-auth client="vpn" type="init"><version who="vpn">v9</version></config-auth>'
        answer = '<config-auth client="vpn" type="auth-reply"><auth>{}</auth></config-auth>'
        for path, body in [
            ("/", start),
            ("/auth", answer.format(f"<username>{USER}</username><group_list>office</group_list>")),
            ("/auth", answer.format(f"<password>{PASSWORD}</password>")),
        ]:
            body = '<?xml version="1.0" encoding="UTF-8"?>\n' + body
            lines = [
                f"POST {path} HTTP/1.1",
                "Host: vpn.test",
                "User-Agent: Open AnyConnect VPN Agent v9",
                "X-Aggregate-Auth: 1",
                "X-Transcend-Version: 1",
                f"Content-Length: {len(body.encode())}",
            ]
            if cookies:
                lines.append("Cookie: " + "; ".join(f"{k}={v}" for k, v in cookies.items()))
            connection.sendall("\r\n".join(lines).encode() + b"\r\n\r\n" + body.encode())
            status = stream.readline().decode()
            length = 0
            while (line := stream.readline().decode("latin-1").strip()) != "":
                name, _, value = line.partition(":")
                if name.lower() == "set-cookie":
                    key, _, cookie = value.strip().split(";")[0].partition("=")
                    cookies[key] = cookie
                elif name.lower() == "content-length":
                    length = int(value)
            stream.read(length)
            if " 200 " not in status:
                raise RuntimeError(f"ocserv answered {status.strip()} on {path}")
        return cookies["webvpn"]


def login_form(request):
    keys = [request.headers.get(f"x-anyconnect-strap-{k}pubkey") for k in ("", "dh-")]
    external = "single-sign-on-external-browser" in request.body and all(keys)
    if not external or request.path == "/embedded":
        # What an old client gets: a mode in which only a built-in browser works.
        mode, session = "embedded", "unsupported"
    else:
        mode, session = "external", secrets.token_hex(8)
        sessions[session] = {"signing": keys[0], "dh": keys[1], "token": None}
    log("login form", mode, session)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
<opaque is-for="sg"><session>{session}</session></opaque>
<auth id="main">
<title>Login</title>
<message>Please complete the authentication process in the AnyConnect Login window.</message>
<sso-v2-login>https://sso.test/saml/login?s={session}</sso-v2-login>
<sso-v2-login-final>https://sso.test/saml/done</sso-v2-login-final>
<sso-v2-token-cookie-name>acSamlv2Token</sso-v2-token-cookie-name>
<sso-v2-error-cookie-name>acSamlv2Error</sso-v2-error-cookie-name>
<sso-v2-browser-mode>{mode}</sso-v2-browser-mode>
<form><input type="sso" name="sso-token"></input></form>
</auth>
</config-auth>"""


HOST_CHECK = """<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
<host-scan>
<host-scan-ticket>1234</host-scan-ticket>
<host-scan-token>5678</host-scan-token>
<host-scan-base-uri>/CACHE/sdesktop/hostscan</host-scan-base-uri>
<host-scan-wait-uri>/+CSCOE+/sdesktop/wait.html</host-scan-wait-uri>
</host-scan>
<auth id="main"><form></form></auth>
</config-auth>"""


def finish_login(connection, request):
    session = sessions.pop(re.search(r"<session>(\w+)</session>", request.body)[1], None)
    token = re.search(r"<sso-token>(\w+)</sso-token>", request.body)
    if not session or not token or token[1] != session["token"]:
        log("login refused: wrong token")
        return reply(connection, "401 Unauthorized")
    cookie = ocserv_login()
    owners[cookie] = session["signing"]
    log("login accepted")
    reply(
        connection,
        "200 OK",
        '<?xml version="1.0" encoding="UTF-8"?>\n<config-auth client="vpn" type="complete">'
        '<auth id="success"><title>SSL VPN Service</title></auth></config-auth>',
        [("Set-Cookie", f"webvpn={cookie}; Secure; HttpOnly")],
    )


def browser_login(connection, request):
    session = sessions.get(parse_qs(urlsplit(request.path).query).get("s", [""])[0])
    if not session:
        return reply(connection, "404 Not Found")
    session["token"] = secrets.token_hex(16)
    blob = quote(encrypt_token(session["dh"], session["token"]), safe="")
    done = quote("https://sso.test/saml/done", safe="")
    log("browser logged in")
    reply(
        connection,
        "302 Found",
        headers=[("Location", f"http://localhost:29786/api/sso/{blob}?return={done}")],
    )


def relay(connection, request):
    """Hands the tunnel to ocserv, if it comes from the client that logged in."""
    cookie = re.search(r"webvpn=([^;\s]+)", request.headers.get("cookie", ""))
    key = request.headers.get("x-anyconnect-strap-pubkey")
    # The key is part of what OpenConnect prints as its cookie. A real gateway binds
    # the session to it, so a hand-over that loses it must fail here too.
    if not cookie or not key or owners.get(cookie[1]) != key:
        log("tunnel refused: this is not the client that logged in")
        return reply(connection, "401 Unauthorized")
    log("tunnel accepted")
    upstream = ocserv_connection()
    upstream.sendall(request.raw)

    def copy(source, target):
        try:
            while data := source.recv(65536):
                target.sendall(data)
        except OSError:
            pass
        for end in (source, target):
            try:
                end.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    back = threading.Thread(target=copy, args=(upstream, connection), daemon=True)
    back.start()
    copy(connection, upstream)
    back.join()


def serve(raw, context):
    try:
        with context.wrap_socket(raw, server_side=True) as connection:
            stream = connection.makefile("rb", buffering=0)
            while (request := Request(stream)).method:
                log(request.method, urlsplit(request.path).path)
                if request.method == "CONNECT":
                    return relay(connection, request)
                if request.path == "/hostcheck":
                    reply(connection, "200 OK", HOST_CHECK)
                elif request.method == "POST" and 'type="init"' in request.body:
                    reply(connection, "200 OK", login_form(request))
                elif request.method == "POST":
                    finish_login(connection, request)
                elif request.path.startswith("/saml/login?"):
                    browser_login(connection, request)
                elif request.path == "/saml/done":
                    reply(connection, "200 OK", "You have logged in.", content_type="text/plain")
                else:
                    reply(connection, "404 Not Found")
    except (OSError, ssl.SSLError) as error:
        log("connection ended:", error)


def main():
    global arguments
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("cert", "key", "ca"):
        parser.add_argument(f"--{name}", required=True)
    arguments = parser.parse_args()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(arguments.cert, arguments.key)
    with socket.create_server(ADDRESS) as listener:
        while True:
            raw, _ = listener.accept()
            threading.Thread(target=serve, args=(raw, context), daemon=True).start()


main()
