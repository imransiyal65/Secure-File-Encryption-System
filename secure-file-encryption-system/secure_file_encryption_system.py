"""Secure File Encryption System.
Run:  pip install cryptography   then   python secure_file_encryption_system.py
Sections: 1) SETTINGS AND SECURITY  2) WEB SERVER  3) DESIGN (HTML, CSS, JavaScript)
"""
import hashlib, hmac, json, os, secrets, tempfile, threading, time, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, unquote

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ================= 1) SETTINGS AND SECURITY =================
APP_DIR = Path.home() / ".secure_file_encryption"
USERS, AUDIT = APP_DIR / "users.json", APP_DIR / "audit_chain.jsonl"
MAGIC, ITERATIONS = b"SFV1", 600_000
MAX_TRIES, LOCK_SECONDS, MAX_BYTES = 3, 300, 200 * 1024 * 1024


def derive(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)


def atomic_write(path, data):
    """Write to a temp file first, so a crash never leaves a half-written file."""
    path = Path(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def load_db():
    if not USERS.exists():
        return {"users": {}, "fails": {}}
    return json.loads(USERS.read_text())


def save_db(db):
    atomic_write(USERS, json.dumps(db, indent=2).encode())


def register(user, password):
    db = load_db()
    if len(user) < 3:
        raise ValueError("Username needs at least 3 characters.")
    if (len(password) < 8 or not any(c.isdigit() for c in password)
            or not any(c.isalpha() for c in password)):
        raise ValueError("Password needs 8+ characters with letters and numbers.")
    if user in db["users"]:
        raise ValueError("Username already exists.")
    salt = os.urandom(16)
    db["users"][user] = {"salt": salt.hex(), "hash": derive(password, salt).hex()}
    save_db(db)
    log(user, "REGISTER")


def lock_remaining(user):
    until = load_db()["fails"].get(user, {}).get("until", 0)
    return max(0, int(until - time.time() + 0.999))


def login(user, password):
    if lock_remaining(user):
        raise ValueError("Account is locked. Wait for the timer.")
    db = load_db()
    rec = db["users"].get(user)
    if rec and hmac.compare_digest(derive(password, bytes.fromhex(rec["salt"])).hex(), rec["hash"]):
        db["fails"].pop(user, None)
        save_db(db)
        log(user, "LOGIN")
        return
    fail = db["fails"].get(user, {"count": 0, "until": 0})
    fail["count"] += 1
    left = MAX_TRIES - fail["count"]
    if left <= 0:
        fail = {"count": 0, "until": time.time() + LOCK_SECONDS}
    db["fails"][user] = fail
    save_db(db)
    log(user, "LOGIN_FAILED" if left > 0 else "LOCKED")
    raise ValueError(f"Wrong username or password. Tries left: {left}" if left > 0
                     else "3 wrong attempts. Account locked for 5 minutes.")


def delete_account(user, password):
    login(user, password)  # wrong tries here also count toward the lockout
    db = load_db()
    del db["users"][user]
    save_db(db)
    log(user, "ACCOUNT_DELETED")


def open_protected(user, name, blob, secret):
    """Decrypt a file; 3 wrong file passwords lock decryption for 5 minutes."""
    key = "file|" + user
    wait = lock_remaining(key)
    if wait:
        raise ValueError(f"Decryption locked. Try again in {wait // 60}:{wait % 60:02}.")
    db = load_db()
    try:
        result = decrypt(blob, secret)
    except ValueError:
        count = db["fails"].get(key, {}).get("count", 0) + 1
        locked = count >= MAX_TRIES
        db["fails"][key] = {"count": 0 if locked else count,
                            "until": time.time() + LOCK_SECONDS if locked else 0}
        save_db(db)
        log(user, "DECRYPT_FAILED", name)
        raise ValueError("3 wrong tries. Decryption locked for 5 minutes." if locked else
                         f"Wrong password or changed file. Tries left: {MAX_TRIES - count}")
    db["fails"].pop(key, None)
    save_db(db)
    return result


def encrypt(data, password):
    salt, nonce = os.urandom(16), os.urandom(12)
    return MAGIC + salt + nonce + AESGCM(derive(password, salt)).encrypt(nonce, data, MAGIC)


def decrypt(blob, password):
    if blob[:4] != MAGIC or len(blob) < 48:
        raise ValueError("This is not a valid .sfv file.")
    salt, nonce = blob[4:20], blob[20:32]
    try:
        return AESGCM(derive(password, salt)).decrypt(nonce, blob[32:], MAGIC)
    except InvalidTag:
        raise ValueError("Cannot decrypt: the file was changed or belongs to another password.")


def entry_hash(entry):
    return hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()


def read_log():
    return AUDIT.read_text().splitlines() if AUDIT.exists() else []


def log(user, action, detail=""):
    lines = read_log()
    prev = json.loads(lines[-1])["hash"] if lines else "0" * 64
    entry = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "user": user,
             "action": action, "detail": detail, "prev": prev}
    entry["hash"] = entry_hash(entry)
    with open(AUDIT, "a") as f:
        f.write(json.dumps(entry) + "\n")


def verify_log():
    prev = "0" * 64
    try:
        for line in read_log():
            entry = json.loads(line)
            saved = entry.pop("hash")
            if entry["prev"] != prev or entry_hash(entry) != saved:
                return False
            prev = saved
    except (ValueError, KeyError):
        return False
    return True


# ================= 2) WEB SERVER =================
PORT = 8765
SESSIONS = {}  # token -> (username, password), memory only
LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def send(self, body, status=200, kind="application/json", cookie=None, message=""):
        if kind == "application/json":
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if message:
            self.send_header("X-Msg", quote(message))
        if cookie is not None:
            self.send_header("Set-Cookie", f"sid={cookie}; HttpOnly; SameSite=Strict; Path=/")
        self.end_headers()
        self.wfile.write(body)

    def local(self):
        return self.headers.get("Host") in (f"127.0.0.1:{PORT}", f"localhost:{PORT}")

    def do_GET(self):
        if self.path == "/" and self.local():
            self.send(PAGE.encode(), kind="text/html; charset=utf-8")
        else:
            self.send({"error": "Not found"}, 404)

    def do_POST(self):
        # the custom header stops other websites from calling this local server
        if not self.local() or self.headers.get("X-App") != "1":
            return self.send({"error": "Forbidden"}, 403)
        size = int(self.headers.get("Content-Length", 0))
        if size > MAX_BYTES + 100:
            return self.send({"error": "File is larger than 200 MB."}, 413)
        raw = self.rfile.read(size)
        try:
            with LOCK:
                self.route(raw)
        except ValueError as error:
            name = ""
            if self.path in ("/login", "/delete"):
                name = json.loads(raw).get("user", "") or self.session()[0] or ""
            self.send({"error": str(error), "wait": lock_remaining(name) if name else 0}, 400)

    def token(self):
        return self.headers.get("Cookie", "").partition("sid=")[2].split(";")[0]

    def session(self):
        return SESSIONS.get(self.token(), (None, None))

    def route(self, raw):
        if self.path in ("/login", "/register"):
            data = json.loads(raw)
            user, password = data["user"].strip(), data["password"]
            if self.path == "/register":
                register(user, password)
                return self.send({"ok": True})
            login(user, password)
            token = secrets.token_urlsafe(32)
            SESSIONS[token] = (user, password)
            return self.send({"user": user}, cookie=token)
        user, password = self.session()
        if not user:
            return self.send({"error": "Please sign in again."}, 401)
        if self.path in ("/encrypt", "/decrypt"):
            name = Path(unquote(self.headers.get("X-Name", "file"))).name
            secret = unquote(self.headers.get("X-Pass", ""))
            message = ""
            if self.path == "/encrypt":
                if len(secret) < 8 or not any(c.isdigit() for c in secret) or not any(c.isalpha() for c in secret):
                    raise ValueError("File password needs 8+ characters with letters and numbers.")
                note = unquote(self.headers.get("X-Msg", "")).encode()
                # hidden message and file are encrypted together
                result = encrypt(b"SFEM" + len(note).to_bytes(4, "big") + note + raw, secret)
            else:
                result = open_protected(user, name, raw, secret)
                if result[:4] == b"SFEM":
                    end = 8 + int.from_bytes(result[4:8], "big")
                    message, result = result[8:end].decode(), result[end:]
            log(user, self.path[1:].upper(), name)
            return self.send(result, kind="application/octet-stream", message=message)
        if self.path == "/attack":
            blob = bytearray(encrypt(b"Top secret exam record", password))
            blob[-1] ^= 1
            try:
                decrypt(bytes(blob), password)
            except ValueError:
                log(user, "ATTACK_DEMO", "tampering detected")
                return self.send({"blocked": True})
            return self.send({"blocked": False})
        if self.path == "/activity":
            rows = [json.loads(line) for line in read_log()]
            return self.send({"valid": verify_log(),
                              "rows": [r for r in rows if r["user"] == user][-8:][::-1]})
        if self.path == "/delete":
            delete_account(user, json.loads(raw)["password"])
        elif self.path == "/logout":
            log(user, "LOGOUT")
        else:
            return self.send({"error": "Not found"}, 404)
        SESSIONS.pop(self.token(), None)
        self.send({"ok": True}, cookie="")


# ================= 3) DESIGN =================
PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Secure File Encryption System</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;font-family:Segoe UI,system-ui,sans-serif;color:#e5e9f5;background:radial-gradient(circle at 20% 30%,#15204d,#05060f 65%)}
canvas{position:fixed;inset:0;z-index:0}
main{position:relative;z-index:1;display:flex;flex-wrap:wrap;min-height:100vh;align-items:center;justify-content:space-around;padding:24px;gap:24px}
.hero{text-align:center;align-self:flex-end}
h1{margin:0;font-size:clamp(24px,3.4vw,42px);letter-spacing:2px;background:linear-gradient(#fff,#8d99b8 45%,#fff 55%,#22d3ee);-webkit-background-clip:text;color:transparent;animation:rise 1.4s ease-out}
@keyframes rise{from{opacity:0;transform:perspective(500px) rotateX(70deg) translateY(40px)}}
.card{width:min(400px,100%);padding:30px;border-radius:22px;background:#ffffff0f;backdrop-filter:blur(18px);border:1px solid #ffffff2e;box-shadow:0 0 25px #3b82f666,0 0 60px #a855f733,inset 0 1px #ffffff40;animation:glow 4s infinite alternate;transition:.6s}
@keyframes glow{to{box-shadow:0 0 30px #a855f788,0 0 70px #22d3ee44,inset 0 1px #ffffff40}}
nav{display:flex;flex-wrap:wrap;gap:6px}nav button{flex:1;width:auto}nav button.on{outline:2px solid #fff}
code{display:block;word-break:break-all;color:#34d399;font-size:12px}td,th{text-align:left}
input,textarea{width:100%;padding:12px;margin:7px 0;border-radius:10px;border:1px solid #ffffff30;background:#05060fb0;color:#fff;font-size:15px}
button{width:100%;padding:12px;margin:7px 0;border:0;border-radius:10px;cursor:pointer;font-weight:700;color:#fff;background:linear-gradient(90deg,#2563eb,#9333ea,#0891b2,#2563eb);background-size:300%;animation:flow 5s linear infinite}
@keyframes flow{to{background-position:300%}}button:hover{filter:brightness(1.3)}button:disabled{filter:grayscale(1)}
a{color:#22d3ee;cursor:pointer}.row{display:flex;justify-content:space-between;font-size:14px;margin:6px 0}
.pw{position:relative}.pw span{position:absolute;right:12px;top:18px;cursor:pointer}
#msg,#msg2{min-height:22px;color:#fb7185}[hidden]{display:none!important}
#dash{width:min(760px,100%);animation:rise .7s;background:#0b1020ee}table{width:100%;font-size:13px;border-collapse:collapse}td{padding:6px;border-bottom:1px solid #ffffff1c}
</style></head><body>
<main>
<div class="hero" id="hero"><h1>Secure File<br>Encryption System</h1><p><i>Intelligence Beyond Limits</i></p></div>
<section class="card" id="auth">
<h2 id="title">Welcome Back</h2>
<input id="user" placeholder="Username" autocomplete="username">
<div class="pw"><input id="pass" type="password" placeholder="Password"><span id="eye">👁</span></div>
<input id="confirm" type="password" placeholder="Confirm password" hidden>
<div class="row" id="extras"><label><input type="checkbox" id="remember" style="width:auto"> Remember me</label><a id="forgot">Forgot password?</a></div>
<button id="go">SIGN IN</button>
<div class="row"><a id="switch">Create Account</a></div>
<div id="msg"></div>
</section>
<section class="card" id="dash" hidden>
<h2 id="hello"></h2>
<nav><button data-tab="t1">🔒 Encrypt</button><button data-tab="t2">🔓 Decrypt</button><button data-tab="t3">🛡 Security Tests</button><button data-tab="t4">📋 Logs &amp; Risk</button></nav>
<div id="t1" class="tab">
<p><b>Protect a file before sending it.</b> Choose a file and give it its own password.</p>
<input type="file" id="file"><input type="password" id="fp1" placeholder="File password (8+, letters and numbers)"><input type="password" id="fp2" placeholder="Confirm file password">
<textarea id="secretmsg" rows="3" maxlength="2000" placeholder="Secret message (optional)"></textarea>
<button id="enc">Encrypt and Download</button>
<p>Send the .sfv file to the receiver. Send the password separately, for example by phone call.</p></div>
<div id="t2" class="tab" hidden>
<p><b>Open a protected file.</b> Enter the password the sender gave you.</p>
<input type="file" id="sfv" accept=".sfv"><input type="password" id="fp3" placeholder="File password">
<button id="dec">Decrypt and Download</button>
<div id="shown" style="white-space:pre-wrap;word-break:break-word;color:#34d399"></div></div>
<div id="t3" class="tab" hidden>
<p><b>Tampering test:</b> changes 1 bit of an encrypted test file to show that it gets rejected.</p>
<button id="attack">⚔ Run Tampering Attack</button>
<p><b>Integrity check:</b> a SHA-256 fingerprint. Sender and receiver compare it to confirm the file is unchanged.</p>
<input type="file" id="hfile"><input id="expected" placeholder="Sender's SHA-256 (optional)"><button id="hash">Check SHA-256</button><code id="digest"></code></div>
<div id="t4" class="tab" hidden>
<h3 id="chain"></h3><table id="log"></table>
<details><summary>Risk Register (IA)</summary><table>
<tr><th>Threat</th><th>CIA goal</th><th>Control</th><th>Remaining risk</th></tr>
<tr><td>Stolen file</td><td>Confidentiality</td><td>AES-256-GCM</td><td>Weak password</td></tr>
<tr><td>Modified file</td><td>Integrity</td><td>GCM tag</td><td>File deletion</td></tr>
<tr><td>Password guessing</td><td>Confidentiality</td><td>5-minute lockout</td><td>Offline guessing</td></tr>
<tr><td>Password intercepted</td><td>Confidentiality</td><td>Send it separately</td><td>Human error</td></tr>
<tr><td>Edited audit log</td><td>Integrity</td><td>Hash chain</td><td>Whole log rewritten</td></tr>
<tr><td>Forgotten password</td><td>Availability</td><td>None</td><td>Data lost</td></tr></table></details>
<button id="export">Export Security Summary</button></div>
<div id="msg2"></div>
<input id="delpass" type="password" placeholder="Account password (only to delete account)">
<div class="row"><a id="adduser">Add new user</a><a id="del">Delete my account</a><a id="out">Logout</a></div>
</section>
</main>
<script src="https://cdnjs.cloudflare.com/ajax/libs/three.js/r128/three.min.js"></script>
<script>
const $=id=>document.getElementById(id);
let signup=false,boost=0,timer;
async function api(path,body,name){
  const r=await fetch(path,{method:'POST',headers:{'X-App':'1','X-Name':encodeURIComponent(name||'')},body});
  if(!r.ok){const e=await r.json();throw Object.assign(new Error(e.error),e)}
  return r.headers.get('Content-Type').includes('json')?r.json():r.blob();
}
function say(text,ok,id='msg'){$(id).textContent=text;$(id).style.color=ok?'#34d399':'#fb7185'}
function mode(s){signup=s;$('title').textContent=s?'Create Account':'Welcome Back';$('confirm').hidden=!s;$('extras').hidden=s;
  $('go').textContent=s?'CREATE ACCOUNT':'SIGN IN';$('switch').textContent=s?'Back to Sign In':'Create Account';say('')}
function lockout(s){clearInterval(timer);$('go').disabled=true;
  const tick=()=>{if(s<=0){clearInterval(timer);$('go').disabled=false;say('You can try again.',true);return}
    say('⏳ Locked. Try again in '+Math.floor(s/60)+':'+String(s%60).padStart(2,'0'));s--};
  tick();timer=setInterval(tick,1000)}
function show(user){$('auth').hidden=$('hero').hidden=!!user;$('dash').hidden=!user;if(user){$('hello').textContent='Welcome, '+user;activity()}}
async function activity(){const d=await api('/activity');
  $('chain').textContent=d.valid?'✅ Audit log verified':'⚠ Audit log was altered!';
  $('log').textContent='';for(const r of d.rows){const tr=$('log').insertRow();for(const v of [r.time,r.action,r.detail])tr.insertCell().textContent=v}}
$('go').onclick=async()=>{
  const user=$('user').value.trim(),password=$('pass').value;
  try{
    if(signup){if(password!==$('confirm').value)throw new Error('Passwords do not match.');
      await api('/register',JSON.stringify({user,password}));mode(false);$('pass').value='';say('Account created. Sign in now.',true);return}
    boost=1;await api('/login',JSON.stringify({user,password}));
    try{$('remember').checked?localStorage.setItem('user',user):localStorage.removeItem('user')}catch(e){}
    $('pass').value='';say('');setTimeout(()=>show(user),700);
  }catch(e){e.wait?lockout(e.wait):say(e.message)}
};
async function run(path,fileId,passId){const f=$(fileId).files[0],pw=$(passId).value;
  const note=path=='/encrypt'?$('secretmsg').value.trim():'';$('shown').textContent='';
  if((!f&&!note)||!pw)return say('Choose a file (or write a message) and enter the password.',false,'msg2');
  const name=f?f.name:'message';
  if(path=='/encrypt'&&pw!==$('fp2').value)return say('File passwords do not match.',false,'msg2');
  try{const r=await fetch(path,{method:'POST',headers:{'X-App':'1','X-Name':encodeURIComponent(name),'X-Pass':encodeURIComponent(pw),'X-Msg':encodeURIComponent(note)},body:f||''});
    if(!r.ok)throw new Error((await r.json()).error);
    const blob=await r.blob(),got=decodeURIComponent(r.headers.get('X-Msg')||'');
    if(got)$('shown').textContent='📩 Secret message: '+got;
    if(blob.size||!got)save(blob,path=='/encrypt'?name+'.sfv':name.replace(/\.sfv$/i,''));
    $('secretmsg').value='';
    for(const id of ['fp1','fp2','fp3'])$(id).value='';say('Done.',true,'msg2')}
  catch(e){say(e.message,false,'msg2')}activity()}
$('enc').onclick=()=>run('/encrypt','file','fp1');$('dec').onclick=()=>run('/decrypt','sfv','fp3');
const tabs=document.querySelectorAll('nav button');
tabs.forEach(b=>b.onclick=()=>{tabs.forEach(x=>{$(x.dataset.tab).hidden=x!==b;x.classList.toggle('on',x===b)});say('',true,'msg2')});
tabs[0].classList.add('on');
$('out').onclick=async()=>{await api('/logout');location.reload()};
$('del').onclick=async()=>{if(!confirm('Delete your account permanently? Decrypt anything you need first.'))return;
  try{await api('/delete',JSON.stringify({password:$('delpass').value}));location.reload()}catch(e){say(e.message,false,'msg2')}};
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
function save(blob,name){const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=name;a.click()}
$('attack').onclick=async()=>{const d=await api('/attack');alert(d.blocked?'ATTACK BLOCKED: 1 bit of a test file was changed, and decryption was refused.':'Attack was NOT blocked.');activity()};
$('hash').onclick=async()=>{const f=$('hfile').files[0];if(!f)return say('Choose a file first.',false,'msg2');
  const h=hex(await crypto.subtle.digest('SHA-256',await f.arrayBuffer())),want=$('expected').value.trim().toLowerCase();
  $('digest').textContent=h+(want?(want===h?'  ✅ MATCH':'  ⚠ MISMATCH'):'')};
$('export').onclick=async()=>{const d=await api('/activity');save(new Blob(['SECURITY SUMMARY\nEncryption: AES-256-GCM\nPasswords: PBKDF2-HMAC-SHA256, 600,000 iterations\nLockout: 3 tries, 5 minutes\nAudit log valid: '+d.valid+'\n']),'security_summary.txt')};
$('adduser').onclick=async()=>{await api('/logout');$('user').value='';mode(true);show(null)};
let idle;function awake(){clearTimeout(idle);idle=setTimeout(async()=>{if(!$('dash').hidden){await api('/logout');location.reload()}},600000)}
['mousemove','keydown','click'].forEach(e=>addEventListener(e,awake));awake();
$('switch').onclick=()=>mode(!signup);
$('eye').onclick=()=>$('pass').type=$('pass').type=='password'?'text':'password';
$('forgot').onclick=()=>say('For your security, passwords cannot be recovered. Create a new account.');
$('pass').onkeydown=e=>{if(e.key=='Enter'&&!$('go').disabled)$('go').click()};
try{$('user').value=localStorage.getItem('user')||'';$('remember').checked=!!$('user').value}catch(e){}

if(window.THREE){try{
  const R=new THREE.WebGLRenderer({antialias:true,alpha:true}),S=new THREE.Scene(),C=new THREE.PerspectiveCamera(55,1,.1,100);
  document.body.prepend(R.domElement);C.position.z=9;
  const globe=new THREE.Group();S.add(globe);
  const wire=(g,color,opacity)=>new THREE.Mesh(g,new THREE.MeshBasicMaterial({color,wireframe:true,transparent:true,opacity}));
  const shell=wire(new THREE.IcosahedronGeometry(1.8,3),0x22d3ee,.45),core=wire(new THREE.IcosahedronGeometry(1,1),0xa855f7,.8);
  globe.add(shell,core);
  const rings=[0x3b82f6,0xa855f7,0x22d3ee].map((c,i)=>{const m=new THREE.Mesh(new THREE.TorusGeometry(2.3+i*.3,.02,8,100),new THREE.MeshBasicMaterial({color:c}));m.rotation.set(i+1,i,0);globe.add(m);return m});
  const pts=new THREE.BufferGeometry();pts.setAttribute('position',new THREE.Float32BufferAttribute(Array.from({length:2400},()=>(Math.random()-.5)*24),3));
  const stars=new THREE.Points(pts,new THREE.PointsMaterial({color:0xc0c8e0,size:.035}));S.add(stars);
  let mx=0,my=0;onmousemove=e=>{mx=e.clientX/innerWidth-.5;my=e.clientY/innerHeight-.5};
  const size=()=>{R.setSize(innerWidth,innerHeight);C.aspect=innerWidth/innerHeight;C.updateProjectionMatrix();globe.position.x=innerWidth>850?-2.8:0;globe.position.y=.6};
  onresize=size;size();
  (function loop(){requestAnimationFrame(loop);boost*=.98;
    shell.rotation.y+=.003+boost*.05;core.rotation.x-=.008+boost*.08;shell.material.opacity=.45+boost*.55;
    rings.forEach((r,i)=>{r.rotation.x+=.004*(i+1);r.rotation.y+=.003});
    globe.rotation.x+=(my*.6-globe.rotation.x)*.05;globe.rotation.y+=(mx*.9-globe.rotation.y)*.05;
    globe.scale.setScalar(1+boost*.15);stars.rotation.y+=.0006;C.position.x+=(mx-C.position.x)*.03;
    R.render(S,C)})();
}catch(e){}}
</script></body></html>
"""


if __name__ == "__main__":
    APP_DIR.mkdir(exist_ok=True)
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"Open http://127.0.0.1:{PORT}  (Ctrl+C to stop)")
    webbrowser.open(f"http://127.0.0.1:{PORT}")
    server.serve_forever()
