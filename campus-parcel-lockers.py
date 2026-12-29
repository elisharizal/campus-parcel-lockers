"""
Campus Parcel Lockers
Diffie-Hellman + SHA-256 + RSA signature + encryption, with a web interface.
Run: python smart_locker_web.py  (no extra library needed, opens your browser)

Note: p = 53 and n = 3233 are small on purpose so the calculations can be
checked by hand. Numbers this small are NOT safe for a real system.
"""
import hashlib
import json
import secrets
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCKERS = ["L01", "L02", "L03", "L04", "L05"]


# ==========================================
# CRYPTOGRAPHY ENGINE
# ==========================================
def diffie_hellman_exchange(p=53, g=2, locker_priv=15, backend_priv=21):
    locker_pub = pow(g, locker_priv, p)
    backend_pub = pow(g, backend_priv, p)
    shared_secret = pow(backend_pub, locker_priv, p)
    backend_secret = pow(locker_pub, backend_priv, p)
    return locker_pub, backend_pub, shared_secret, backend_secret


def explain_pow(base, exponent, modulus):
    """Return the working for base^exponent mod modulus (repeated squaring)."""
    powers, used = [], []
    value, k, remaining = base % modulus, 1, exponent
    while remaining:
        powers.append(f"{base}^{k}={value}")
        if remaining & 1:
            used.append((k, value))
        value, k, remaining = value * value % modulus, k * 2, remaining >> 1
    return [
        f"{base}^{exponent} mod {modulus}",
        "  " + ", ".join(powers),
        f"  {exponent} = " + " + ".join(str(k) for k, _ in reversed(used)),
        "  " + " x ".join(str(v) for _, v in reversed(used))
        + f" mod {modulus} = {pow(base, exponent, modulus)}",
    ]


def sha256_bytes(data: str) -> bytes:
    return hashlib.sha256(data.encode("utf-8")).digest()


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def xor_crypt(data: bytes, key: bytes) -> bytes:
    """XOR data with the keystream SHA-256(key + block number), so no block repeats."""
    stream = b""
    block = 0
    while len(stream) < len(data):
        stream += hashlib.sha256(key + block.to_bytes(4, "big")).digest()
        block += 1
    return bytes(d ^ k for d, k in zip(data, stream))


def encrypt_payload(plaintext: str, shared_secret: int) -> str:
    key = sha256_bytes(str(shared_secret))
    return xor_crypt(plaintext.encode("utf-8"), key).hex()


def decrypt_payload(ciphertext_hex: str, shared_secret: int) -> str:
    key = sha256_bytes(str(shared_secret))
    return xor_crypt(bytes.fromhex(ciphertext_hex), key).decode("utf-8")


# Small RSA key for the demo (p=61, q=53)
RSA_PUB = (17, 3233)
RSA_PRIV = (2753, 3233)


def sign_message(message: str, private_key=RSA_PRIV) -> int:
    d, n = private_key
    msg_hash_int = int(sha256_hex(message), 16) % n
    return pow(msg_hash_int, d, n)


# ==========================================
# LOCKER LOGIC
# ==========================================
class LockerSystem:
    def __init__(self):
        self.current_otp = None
        self.current_locker = None

    def deliver_otp(self, locker_id: str, tamper: bool) -> dict:
        self.current_locker = locker_id
        self.current_otp = None

        # 1. Diffie-Hellman key exchange (random private keys for each session)
        p, g = 53, 2
        a = secrets.randbelow(p - 3) + 2
        b = secrets.randbelow(p - 3) + 2
        A, B, shared_secret, server_secret = diffie_hellman_exchange(p, g, a, b)

        # 2. Server creates the OTP, hash and digital signature
        otp = str(secrets.randbelow(900000) + 100000)
        payload = f"LOCKER={locker_id}|OTP={otp}"
        original_hash = sha256_hex(payload)
        signature = sign_message(payload, RSA_PRIV)

        # 3. Server encrypts the payload, hash and signature as one packet
        packet = f"{payload}#{original_hash}#{signature}"
        ciphertext_hex = encrypt_payload(packet, server_secret)

        # 4. Hacker changes the ciphertext in transit (last OTP digit) without the key
        received_hex = ciphertext_hex
        if tamper:
            data = bytearray.fromhex(received_hex)
            data[len(payload) - 1] ^= 1
            received_hex = data.hex()

        # 5. Locker decrypts with its own secret, then checks the hash and signature
        received_packet = decrypt_payload(received_hex, shared_secret)
        received_payload, received_hash, received_sign = received_packet.split("#")
        computed_hash = sha256_hex(received_payload)
        hash_ok = computed_hash == received_hash

        e, n = RSA_PUB
        expected_hash_int = int(computed_hash, 16) % n
        recovered_hash_int = pow(int(received_sign), e, n)
        sig_ok = expected_hash_int == recovered_hash_int

        # Store the OTP only if both checks pass
        accepted = hash_ok and sig_ok
        if accepted:
            self.current_otp = received_payload.split("OTP=")[1]

        return {
            "accepted": accepted, "locker": locker_id, "sms_otp": otp if accepted else None,
            "p": p, "g": g, "a": a, "b": b, "A": A, "B": B,
            "locker_secret": shared_secret, "server_secret": server_secret,
            "work_A": explain_pow(g, a, p), "work_B": explain_pow(g, b, p),
            "work_locker": explain_pow(B, a, p), "work_server": explain_pow(A, b, p),
            "key": sha256_hex(str(shared_secret)),
            "plaintext": payload, "hash": original_hash, "signature": signature,
            "sent": ciphertext_hex, "received": received_hex, "decrypted": received_payload,
            "packet_hash": received_hash, "computed_hash": computed_hash, "hash_ok": hash_ok,
            "sig_check": f"{received_sign}^{e} mod {n} = {recovered_hash_int}",
            "hash_mod": f"hash mod {n} = {expected_hash_int}", "sig_ok": sig_ok,
        }

    def open_locker(self, pin: str) -> dict:
        if self.current_otp is None:
            return {"result": "none", "locker": self.current_locker}
        if pin != self.current_otp:
            return {"result": "wrong", "locker": self.current_locker}
        self.current_otp = None  # OTP can be used once
        return {"result": "open", "locker": self.current_locker}


# ==========================================
# WEB PAGE
# ==========================================
PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Campus Parcel Lockers</title>
<style>
:root {
  --page: #e9eef0; --panel: #fff; --ink: #12262b; --soft: #52666c; --line: #d3dcdf;
  --steel: #176b6b; --steel-dark: #0f4f50; --tape: #e8792b; --tint: #f3f7f7;
  --good: #1b7a45; --good-bg: #e2f4e9; --bad: #b3261e; --bad-bg: #fce8e6;
  --mono: ui-monospace, "Cascadia Mono", Consolas, Menlo, monospace;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--page); color: var(--ink);
  font: 16px/1.5 "Segoe UI Variable", "Segoe UI", system-ui, -apple-system, Roboto, sans-serif; }
button, input { font: inherit; color: inherit; }
:focus-visible { outline: 3px solid var(--tape); outline-offset: 2px; }
header { max-width: 1240px; margin: 0 auto; padding: 22px 24px 14px;
  display: flex; justify-content: space-between; align-items: center; gap: 16px; }
h1 { font-size: 22px; margin: 0; letter-spacing: -.01em; }
h2 { font-size: 18px; margin: 0 0 14px; }
main { max-width: 1240px; margin: 0 auto; padding: 0 24px 40px; display: grid;
  grid-template-columns: minmax(0, 5fr) minmax(0, 6fr); gap: 20px; align-items: start; }
main.solo { grid-template-columns: minmax(0, 620px); justify-content: center; }
main.solo #steps { display: none; }
.panel { background: var(--panel); border-radius: 18px; padding: 24px; }
.ghost { background: none; border: 1px solid #a9b8bc; border-radius: 10px; padding: 8px 14px; cursor: pointer; }
.ghost:hover { background: #fff; }

.wall { display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; background: #0c3b3d;
  padding: 12px; border-radius: 14px; }
.bay { position: relative; aspect-ratio: 3 / 5; background: #072527; border: 0; padding: 0;
  border-radius: 6px; cursor: pointer; perspective: 500px; }
.bay::before { content: ""; position: absolute; left: 18%; right: 18%; bottom: 8%; height: 34%;
  border-radius: 3px; background: linear-gradient(90deg, #c99a62 42%, var(--tape) 42% 58%, #c99a62 58%); }
.door { position: absolute; inset: 0; border-radius: 6px; background: var(--steel); color: #fff;
  transform-origin: left; transition: transform .7s cubic-bezier(.3, .8, .3, 1);
  display: flex; flex-direction: column; justify-content: space-between; align-items: center; padding: 12px 0; }
.door b { font-size: 17px; }
.door i { width: 44%; height: 14px; border-block: 2px solid var(--steel-dark); }
.lamp { width: 10px; height: 10px; border-radius: 50%; background: #0c3b3d; }
.bay[aria-checked=true] { box-shadow: 0 0 0 3px #0c3b3d, 0 0 0 6px var(--tape); }
.bay.ready .lamp { background: #ffd34d; } .bay.open .lamp { background: #6ee7a0; } .bay.blocked .lamp { background: #ff6b5f; }
.bay.open .door { transform: rotateY(-72deg); }

.switch { display: flex; align-items: center; gap: 12px; margin: 20px 0 16px; cursor: pointer; }
.switch input { appearance: none; flex: none; width: 44px; height: 26px; border-radius: 13px; background: #9fb0b5;
  position: relative; margin: 0; cursor: pointer; transition: background .2s; }
.switch input::after { content: ""; position: absolute; width: 20px; height: 20px; border-radius: 50%;
  background: #fff; top: 3px; left: 3px; transition: left .2s; }
.switch input:checked { background: var(--bad); } .switch input:checked::after { left: 21px; }
.main-btn { width: 100%; border: 0; border-radius: 12px; padding: 13px; font-weight: 600; cursor: pointer;
  background: var(--ink); color: #fff; }
.main-btn:hover { background: #21424a; }
.main-btn.go { background: var(--steel); } .main-btn.go:hover { background: var(--steel-dark); }

.sms { margin: 20px 0; padding: 14px 16px; border-radius: 16px 16px 16px 4px; background: var(--tint); }
.sms small { display: block; color: var(--soft); }
.sms strong { font: 600 26px/1.3 var(--mono); letter-spacing: .12em; }
.sms.bad { background: var(--bad-bg); color: var(--bad); }
.pin { position: relative; margin: 6px 0 12px; }
.pin input { position: absolute; inset: 0; width: 100%; height: 100%; opacity: 0; cursor: text; }
.cells { display: grid; grid-template-columns: repeat(6, 1fr); gap: 8px; }
.cells span { height: 56px; border: 1.5px solid #a9b8bc; border-radius: 10px; display: grid; place-items: center;
  font: 600 24px var(--mono); }
.pin input:focus ~ .cells span.now { border-color: var(--tape); box-shadow: 0 0 0 3px #e8792b40; }
.status { margin-top: 14px; padding: 12px 16px; border-radius: 12px; font-weight: 600; background: var(--tint); }
.status.good { background: var(--good-bg); color: var(--good); } .status.bad { background: var(--bad-bg); color: var(--bad); }

.empty { color: var(--soft); margin: 0; }
.step { display: grid; grid-template-columns: 34px minmax(0, 1fr); gap: 14px; padding-bottom: 22px; position: relative; }
.step:not(:last-child)::before { content: ""; position: absolute; left: 16px; top: 34px; bottom: 0; width: 2px; background: var(--line); }
.num { width: 34px; height: 34px; border-radius: 50%; background: var(--ink); color: #fff; display: grid;
  place-items: center; font-weight: 600; font-size: 15px; }
.step h3 { font-size: 16px; margin: 5px 0 8px; }
.duo { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.card { background: var(--tint); border-radius: 12px; padding: 12px 14px; }
.card h4 { margin: 0 0 6px; font-size: 14px; }
.card p { margin: 0 0 2px; font-size: 14px; }
.card pre { margin: 2px 0 10px; font: 12px/1.55 var(--mono); white-space: pre-wrap; color: var(--soft); }
.card pre:last-child { margin-bottom: 0; }
dl { margin: 0; } dt { font-size: 13px; color: var(--soft); } dd { margin: 0 0 8px; font: 13px/1.5 var(--mono); overflow-wrap: anywhere; }
dd:last-child { margin-bottom: 0; }
mark { background: var(--bad); color: #fff; border-radius: 3px; padding: 0 2px; }
.verdict { display: inline-block; border-radius: 8px; padding: 3px 10px; font-size: 14px; font-weight: 600; margin-top: 10px; }
.verdict.good { background: var(--good-bg); color: var(--good); } .verdict.bad { background: var(--bad-bg); color: var(--bad); }
@media (max-width: 860px) { main { grid-template-columns: minmax(0, 1fr); } }
@media (max-width: 480px) { header, main { padding-inline: 14px; } .panel { padding: 16px; } .duo { grid-template-columns: 1fr; }
  .cells span { height: 48px; } }
@media (prefers-reduced-motion: reduce) { * { transition: none !important; } }
</style>
</head>
<body>
<header>
  <h1>Campus Parcel Lockers</h1>
  <button class="ghost" id="toggle" aria-expanded="true" aria-controls="steps">Hide security steps</button>
</header>
<main id="main">
  <section class="panel" id="kiosk">
    <h2 id="pick">Choose a locker</h2>
    <div class="wall" id="wall" role="radiogroup" aria-labelledby="pick"></div>
    <label class="switch"><input type="checkbox" role="switch" id="tamper"> Let a hacker change the OTP in transit</label>
    <button class="main-btn" id="send">Send OTP</button>
    <div class="sms" id="sms" aria-live="polite"><small>Student's phone</small><span>No message yet</span></div>
    <form id="form" novalidate>
      <label for="pin">Enter the 6-digit PIN</label>
      <div class="pin">
        <input id="pin" inputmode="numeric" autocomplete="off" maxlength="6" aria-describedby="status">
        <div class="cells" id="cells" aria-hidden="true"></div>
      </div>
      <button class="main-btn go">Open locker</button>
    </form>
    <div class="status" id="status" aria-live="polite">Door locked</div>
  </section>
  <section class="panel" id="steps">
    <h2>Security steps</h2>
    <div id="log"><p class="empty">Send an OTP to see how the locker and server protect it.</p></div>
  </section>
</main>
<script>
const $ = id => document.getElementById(id);
const names = ["L01", "L02", "L03", "L04", "L05"];
let chosen = "L04";

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}
function choose(name, focus) {
  chosen = name;
  for (const bay of $("wall").children) {
    const on = bay.dataset.name === name;
    bay.setAttribute("aria-checked", on);
    bay.tabIndex = on ? 0 : -1;
    if (on && focus) bay.focus();
  }
}
function mark(name, state) {
  for (const bay of $("wall").children) bay.className = "bay" + (bay.dataset.name === name ? " " + state : "");
}
function setStatus(text, kind) {
  $("status").textContent = text;
  $("status").className = "status " + (kind || "");
}
function drawPin() {
  const value = $("pin").value;
  [...$("cells").children].forEach((cell, i) => {
    cell.textContent = value[i] || "";
    cell.className = i === Math.min(value.length, 5) ? "now" : "";
  });
}
async function post(path, data) {
  const reply = await fetch(path, { method: "POST", body: JSON.stringify(data) });
  if (!reply.ok) throw new Error("request failed");
  return reply.json();
}

function step(number, title, ...content) {
  const row = el("div", "step"), body = el("div");
  row.append(el("div", "num", number), body);
  body.append(el("h3", "", title), ...content);
  $("log").append(row);
}
function list(items) {
  const card = el("div", "card"), dl = el("dl");
  for (const [name, value] of items) {
    const dd = el("dd");
    dd.append(value);
    dl.append(el("dt", "", name), dd);
  }
  card.append(dl);
  return card;
}
function side(name, privateKey, publicKey, work1, secret, work2) {
  const card = el("div", "card");
  card.append(el("h4", "", name), el("p", "", privateKey), el("p", "", publicKey), el("pre", "", work1.join("\n")),
    el("p", "", secret), el("pre", "", work2.join("\n")));
  return card;
}
function verdict(ok, yes, no) { return el("span", "verdict " + (ok ? "good" : "bad"), ok ? yes : no); }
function changed(sent, received) {
  const span = el("span");
  let at = 0;
  while (at < sent.length && sent.substr(at, 2) === received.substr(at, 2)) at += 2;
  span.append(received.slice(0, at), el("mark", "", received.substr(at, 2)), received.slice(at + 2));
  return span;
}
function showSteps(d) {
  $("log").replaceChildren();
  const duo = el("div", "duo");
  duo.append(
    side("Locker", "Private key a = " + d.a, "Public key A = " + d.A, d.work_A, "Shared secret S = " + d.locker_secret, d.work_locker),
    side("Server", "Private key b = " + d.b, "Public key B = " + d.B, d.work_B, "Shared secret S = " + d.server_secret, d.work_server));
  step(1, `Diffie-Hellman key exchange, p = ${d.p} and g = ${d.g}`, duo,
    verdict(d.locker_secret === d.server_secret, "Both secrets match", "Secrets do not match"));
  step(2, "Encryption key", list([["SHA-256 of the shared secret (shown for the demo only)", d.key]]));
  step(3, "Server hashes and signs", list([["Plaintext", d.plaintext], ["SHA-256 hash", d.hash], ["RSA signature", d.signature]]));
  const transit = [["Ciphertext sent (plaintext + hash + signature)", d.sent]];
  if (d.sent !== d.received) transit.push(["Changed by the hacker", changed(d.sent, d.received)]);
  transit.push(["Decrypted by the locker", d.decrypted]);
  step(4, "Encrypt, send and decrypt", list(transit));
  const checks = el("div", "duo"), hash = list([["Hash in packet", d.packet_hash], ["Hash calculated", d.computed_hash]]),
    sign = list([["Signature check", d.sig_check], ["Calculated hash", d.hash_mod]]);
  hash.append(verdict(d.hash_ok, "Hash matches", "Hash is different"));
  sign.append(verdict(d.sig_ok, "Signature valid", "Signature invalid"));
  checks.append(hash, sign);
  step(5, "Locker verifies", checks);
}
function showSms(lines, bad) {
  $("sms").className = "sms" + (bad ? " bad" : "");
  $("sms").replaceChildren(el("small", "", "Student's phone"), ...lines);
}

names.forEach(name => {
  const bay = el("button", "bay"), door = el("span", "door");
  bay.type = "button"; bay.dataset.name = name;
  bay.setAttribute("role", "radio"); bay.setAttribute("aria-label", "Locker " + name);
  door.append(el("span", "lamp"), el("b", "", name), el("i"));
  bay.append(door);
  bay.onclick = () => choose(name);
  bay.onkeydown = event => {
    const move = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: 4, ArrowUp: 4 }[event.key];
    if (move) { event.preventDefault(); choose(names[(names.indexOf(name) + move) % 5], true); }
  };
  $("wall").append(bay);
});
for (let i = 0; i < 6; i++) $("cells").append(el("span"));
choose(chosen); drawPin();

$("pin").oninput = () => { $("pin").value = $("pin").value.replace(/\D/g, ""); drawPin(); };
$("toggle").onclick = () => {
  const hidden = $("main").classList.toggle("solo");
  $("toggle").textContent = hidden ? "Show security steps" : "Hide security steps";
  $("toggle").setAttribute("aria-expanded", !hidden);
};
$("send").onclick = async () => {
  try {
    const d = await post("/api/send", { locker: chosen, tamper: $("tamper").checked });
    $("pin").value = ""; drawPin(); showSteps(d);
    if (d.accepted) {
      mark(d.locker, "ready");
      showSms([el("span", "", `Your parcel is in locker ${d.locker}. Your PIN is `), el("br"), el("strong", "", d.sms_otp)]);
      setStatus(`Locker ${d.locker} is ready. Enter the PIN.`);
    } else {
      mark(d.locker, "blocked");
      showSms([el("span", "", "The OTP was changed in transit. Please request a new one.")], true);
      setStatus("Delivery blocked. The door stays locked.", "bad");
    }
  } catch { setStatus("Cannot reach the program. Check that it is still running.", "bad"); }
};
$("form").onsubmit = async event => {
  event.preventDefault();
  if ($("pin").value.length < 6) { setStatus("Enter all 6 digits.", "bad"); $("pin").focus(); return; }
  try {
    const d = await post("/api/open", { pin: $("pin").value });
    if (d.result === "none") { setStatus("There is no active OTP. Send a new one first.", "bad"); return; }
    $("pin").value = ""; drawPin();
    if (d.result === "open") { mark(d.locker, "open"); setStatus(`Locker ${d.locker} is open. Take your parcel.`, "good"); }
    else { setStatus("Wrong PIN. Try again.", "bad"); $("pin").focus(); }
  } catch { setStatus("Cannot reach the program. Check that it is still running.", "bad"); }
};
</script>
</body>
</html>
"""


# ==========================================
# LOCAL WEB SERVER (THIS COMPUTER ONLY)
# ==========================================
system = LockerSystem()
lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def reply(self, status: int, content_type: str, body: str):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            self.reply(200, "text/html", PAGE)
        else:
            self.reply(404, "text/plain", "Not found")

    def do_POST(self):
        try:
            size = min(int(self.headers.get("Content-Length", 0)), 2000)
            data = json.loads(self.rfile.read(size))
            with lock:
                if self.path == "/api/send" and data["locker"] in LOCKERS:
                    result = system.deliver_otp(data["locker"], data["tamper"] is True)
                elif self.path == "/api/open":
                    result = system.open_locker(str(data["pin"]))
                else:
                    raise ValueError("unknown request")
        except (ValueError, KeyError, TypeError):
            self.reply(400, "application/json", '{"error": "Bad request"}')
            return
        self.reply(200, "application/json", json.dumps(result))

    def log_message(self, *args):
        pass  # keep the terminal quiet


def main():
    try:
        server = ThreadingHTTPServer(("127.0.0.1", 8000), Handler)
    except OSError:  # port 8000 is busy, so let the computer choose one
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    url = f"http://127.0.0.1:{server.server_port}/"
    print(f"Campus Parcel Lockers is running at {url}")
    print("Press Ctrl+C to stop.")
    webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")


if __name__ == "__main__":
    main()