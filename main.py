"""CyberAI - FastAPI API — v2.2 auth + forgot password integrated"""
import time, logging, base64
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Depends, Header, File, UploadFile, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, HTMLResponse
from PIL import UnidentifiedImageError
from config import CONFIG
from models.schemas import ChatRequest, ChatResponse, AgentStatus
from agent_system import agent
from rag_pipeline import rag
from tools.multimodal_processor import multimodal
from models.conversation_store import ConversationStore
from models.llm_backend import llm
from models.auth_manager import AuthManager, AuthError  # ← ADAPT if the class name differs

store = ConversationStore()
auth_mgr = AuthManager()

logging.basicConfig(level=CONFIG.log_level)
logger = logging.getLogger("cyberai")


async def get_current_user(authorization: str = Header(None)) -> dict:
    """Dependency: validates the Bearer session token and returns the user."""
    if not authorization:
        raise HTTPException(401, "Session required — please log in")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer":
        raise HTTPException(401, "Format: Authorization: Bearer <token>")
    user = auth_mgr.valider_token(token.strip())   # ← ADAPT: returns user dict or None
    if not user:
        raise HTTPException(401, "Session expired or invalid")
    return user


@asynccontextmanager
async def lifespan(app):
    logger.info("🚀 CyberAI ready!")
    yield

app = FastAPI(title="CyberAI", version="2.2.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

@app.get("/status")
async def status():
    return AgentStatus(status="operational", collections_count=len(rag.collections), uptime_seconds=time.time())

# ================= AUTH =================
def auth_guard(fn, *args, code_erreur=400):
    """Exécute une méthode auth et convertit AuthError en HTTPException propre."""
    try:
        return fn(*args)
    except AuthError as e:
        raise HTTPException(code_erreur, str(e))

@app.post("/auth/register")
async def auth_register(body: dict):
    """Sign up: creates the account + sends the verification code (Brevo)."""
    auth_guard(auth_mgr.register, body.get("email", ""), body.get("password", ""))
    return {"ok": True, "message": "Verification code sent by email"}

@app.post("/auth/verify")
async def auth_verify(body: dict):
    resultat = auth_guard(auth_mgr.verify, body.get("email", ""), str(body.get("code", "")))
    return {"ok": True, "token": resultat["token"]}

@app.post("/auth/resend")
async def auth_resend(body: dict):
    auth_guard(auth_mgr.resend, body.get("email", ""))
    return {"ok": True, "message": "New code sent"}

@app.post("/auth/login")
async def auth_login(body: dict):
    resultat = auth_guard(auth_mgr.login, body.get("email", ""), body.get("password", ""), code_erreur=401)
    return {"ok": True, "token": resultat["token"], "email": resultat.get("email", "")}

@app.post("/auth/logout")
async def auth_logout(user: dict = Depends(get_current_user), authorization: str = Header(None)):
    token = authorization.partition(" ")[2].strip()
    auth_mgr.logout(token)
    return {"ok": True, "message": "Logged out"}

@app.get("/auth/me")
async def auth_me(user: dict = Depends(get_current_user)):
    return {"email": user.get("email", ""), "verified": user.get("verifie", True)}

# ================= FORGOT PASSWORD =================
@app.post("/auth/forgot-password")
async def auth_forgot(body: dict):
    auth_guard(auth_mgr.demande_reset, body.get("email", ""))
    return {"ok": True, "message": "If this account exists, check your inbox. If no code arrives, email delivery may be unavailable."}

@app.post("/auth/reset-password")
async def auth_reset(body: dict):
    auth_guard(auth_mgr.confirmer_reset, body.get("email", ""), str(body.get("code", "")), body.get("new_password", ""))
    return {"ok": True, "message": "Password reset — you can log in"}
# ================= CHAT (protected) =================
@app.post("/chat")
async def chat(req: ChatRequest, user: dict = Depends(get_current_user)):
    uid = str(user["id"])
    cid = req.conversation_id
    conv = store.get(cid) if cid else None
    # CID inexistant OU appartenant à un autre compte → nouvelle conversation
    if not conv or conv.get("user_id") != uid:
        cid = store.creer(titre=req.message[:40], user_id=uid)

    store.ajouter_message(cid, "user", req.message)
    historique = store.historique_llm(cid, max_messages=8)
    reponse = llm.generate(req.message, req.contexte, historique=historique)
    store.ajouter_message(cid, "assistant", reponse)
    return {"reponse": reponse, "conversation_id": cid}


@app.post("/chat_with_image")
async def chat_with_image(
    file: UploadFile = File(...),
    message: str = Form(""),
    conversation_id: str = Form(""),
    user: dict = Depends(get_current_user),
):
    """Answer a chat question using both the uploaded image and its OCR text."""
    if file.content_type and not file.content_type.startswith("image/"):
        raise HTTPException(415, "Please upload an image file")
    data = await file.read(10 * 1024 * 1024 + 1)
    if not data:
        raise HTTPException(400, "The uploaded image is empty")
    if len(data) > 10 * 1024 * 1024:
        raise HTTPException(413, "Image too large (10 MB maximum)")

    prompt = message.strip() or "Describe this image and answer based on what you can see."
    try:
        _, image_format = multimodal.encode_image(data)
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise HTTPException(400, "The uploaded file is not a readable image") from exc

    uid = str(user["id"])
    cid = conversation_id.strip()
    conv = store.get(cid) if cid else None
    if not conv or conv.get("user_id") != uid:
        cid = store.creer(titre=prompt[:40], user_id=uid)

    stored_prompt = prompt + "\n[Image attached]"
    store.ajouter_message(cid, "user", stored_prompt)
    history = store.historique_llm(cid, max_messages=9)[:-1]
    mime = "image/jpeg" if image_format == "jpeg" else f"image/{image_format}"
    response = llm.generate_with_image(prompt, data, mime, historique=history)
    store.ajouter_message(cid, "assistant", response)
    return {"reponse": response, "conversation_id": cid}

# ================= CONVERSATIONS (protected, strict isolation) =================
@app.get("/api/conversations")
def liste_conversations(user: dict = Depends(get_current_user)):
    return store.lister(user_id=user["id"])

@app.post("/api/conversations")
def nouvelle_conversation(user: dict = Depends(get_current_user)):
    return {"id": store.creer(user_id=user["id"])}

@app.get("/api/conversations/{cid}")
def get_conversation(cid: str, user: dict = Depends(get_current_user)):
    conv = store.get(cid)
    if not conv or conv.get("user_id") != str(user["id"]):
        raise HTTPException(404, "Conversation not found")
    return conv

@app.delete("/api/conversations/{cid}")
def delete_conversation(cid: str, user: dict = Depends(get_current_user)):
    conv = store.get(cid)
    if not conv or conv.get("user_id") != str(user["id"]):
        raise HTTPException(404, "Conversation not found")
    store.supprimer(cid)
    return {"ok": True}

# ================= MULTIMODAL (protected) =================
@app.post("/analyze_image")
async def analyze_image(file: UploadFile = File(...), prompt: str = Form("Analyze this image from a cybersecurity perspective"), user: dict = Depends(get_current_user)):
    data = await file.read()
    if len(data) > 10*1024*1024:
        raise HTTPException(400, "Image too large")
    ocr = multimodal.extract_text_ocr(data)
    analysis = multimodal.analyze_image(data, prompt)
    return {"ocr_text": ocr, "analysis": analysis}

@app.post("/speech_to_text")
async def stt(file: UploadFile = File(...), user: dict = Depends(get_current_user)):
    data = await file.read()
    text = multimodal.speech_to_text(data)
    return {"transcription": text}

@app.post("/text_to_speech")
async def tts(text: str = Form(...), user: dict = Depends(get_current_user)):
    audio = multimodal.text_to_speech(text)
    return Response(content=audio, media_type="audio/mpeg",
                    headers={"Content-Disposition": "attachment; filename=cyberai.mp3"})

@app.post("/chat_with_audio")
async def chat_audio(audio: UploadFile = File(...), user: dict = Depends(get_current_user)):
    data = await audio.read()
    user_text = multimodal.speech_to_text(data)
    if user_text.startswith("❌"):
        raise HTTPException(500, user_text)
    result = await agent.process(question=user_text)
    audio_resp = multimodal.text_to_speech(result["response"])
    return {"transcription": user_text, "text_response": result["response"],
            "audio_response_base64": base64.b64encode(audio_resp).decode(),
            "session_id": result["session_id"]}

# ================= DEMO — English UI with full auth screens =================
@app.get("/demo", response_class=HTMLResponse)
async def demo():
    return HTMLResponse(r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CyberAI — Console</title>
<style>
  * { margin:0; padding:0; box-sizing:border-box; }
  body { font-family:'Segoe UI',system-ui,sans-serif; background:#0f1117; color:#e6e9ef; height:100vh; display:flex; }
  #sidebar { width:280px; background:#161922; border-right:1px solid #232836; display:flex; flex-direction:column; }
  #sidebar header { padding:16px; border-bottom:1px solid #232836; }
  #sidebar h1 { font-size:18px; color:#6ee7b7; }
  #btnNouveau { width:100%; margin-top:12px; padding:10px; background:#10b981; color:#04231a; border:none; border-radius:8px; font-weight:700; cursor:pointer; font-size:14px; }
  #btnNouveau:hover { background:#34d399; }
  #userbar { padding:10px 16px; border-bottom:1px solid #232836; font-size:12px; display:flex; justify-content:space-between; align-items:center; gap:6px; }
  #userbar .email { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; color:#aab3c5; }
  #userbar button { background:#1e2430; border:1px solid #2a3140; color:#e6e9ef; border-radius:6px; padding:5px 8px; cursor:pointer; font-size:11px; }
  #userbar button:hover { border-color:#10b981; }
  #liste { flex:1; overflow-y:auto; padding:8px; }
  .conv { padding:10px 12px; border-radius:8px; cursor:pointer; margin-bottom:4px; position:relative; display:flex; justify-content:space-between; align-items:center; gap:8px; }
  .conv:hover { background:#1e2430; }
  .conv.active { background:#10b98122; border:1px solid #10b98166; }
  .conv .titre { font-size:13px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; flex:1; }
  .conv .meta { font-size:11px; color:#8a93a6; }
  .conv .del { visibility:hidden; background:none; border:none; color:#f87171; cursor:pointer; font-size:14px; }
  .conv:hover .del { visibility:visible; }
  .vide { color:#5b6472; font-size:13px; text-align:center; padding:20px; }
  #main { flex:1; display:flex; flex-direction:column; }
  #header { padding:14px 20px; border-bottom:1px solid #232836; font-size:15px; color:#aab3c5; }
  #messages { flex:1; overflow-y:auto; padding:20px; display:flex; flex-direction:column; gap:12px; }
  .msg { max-width:75%; padding:12px 14px; border-radius:12px; font-size:14px; line-height:1.55; white-space:pre-wrap; word-wrap:break-word; }
  .msg.user { align-self:flex-end; background:#10b981; color:#04231a; border-bottom-right-radius:4px; }
  .msg.assistant { align-self:flex-start; background:#1e2430; border:1px solid #2a3140; border-bottom-left-radius:4px; }
  .msg code { background:#0d1117; padding:2px 6px; border-radius:4px; font-family:Consolas,monospace; font-size:13px; }
  .msg pre { background:#0d1117; padding:10px; border-radius:8px; overflow-x:auto; margin:8px 0; }
  .msg pre code { background:none; padding:0; }
  #saisie { padding:16px 20px; border-top:1px solid #232836; display:flex; gap:10px; }
  #input { flex:1; background:#161922; border:1px solid #2a3140; border-radius:10px; padding:12px 14px; color:#e6e9ef; font-size:14px; resize:none; outline:none; }
  #input:focus { border-color:#10b981; }
  #btnEnvoyer { background:#10b981; border:none; border-radius:10px; color:#04231a; font-weight:700; padding:0 20px; cursor:pointer; }
  #btnEnvoyer:disabled { opacity:.5; cursor:wait; }
  #btnImage { background:#1e2430; border:1px solid #2a3140; border-radius:10px; color:#e6e9ef; padding:0 12px; cursor:pointer; }
  #btnImage:hover { border-color:#10b981; }
  #imageFile { display:none; }
  #imageName { max-width:150px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; color:#aab3c5; font-size:12px; align-self:center; }
  #etat { padding:6px 20px; font-size:12px; color:#8a93a6; }
  /* ---- Auth screens ---- */
  #ecranAuth { position:fixed; inset:0; background:#0f1117; display:flex; align-items:center; justify-content:center; z-index:100; }
  .carteAuth { background:#161922; border:1px solid #232836; border-radius:14px; padding:32px; width:340px; }
  .carteAuth h2 { color:#6ee7b7; font-size:20px; margin-bottom:18px; text-align:center; }
  .carteAuth input { width:100%; background:#0f1117; border:1px solid #2a3140; border-radius:8px; padding:11px 12px; color:#e6e9ef; margin-bottom:10px; outline:none; font-size:14px; }
  .carteAuth input:focus { border-color:#10b981; }
  .carteAuth button { width:100%; padding:11px; background:#10b981; color:#04231a; border:none; border-radius:8px; font-weight:700; cursor:pointer; margin-bottom:8px; }
  .carteAuth .lien { background:none; color:#6ee7b7; font-weight:400; border:1px solid #2a3140; }
  .carteAuth .lien:hover { border-color:#10b981; }
  .noteAuth { font-size:12px; color:#8a93a6; margin-bottom:12px; text-align:center; }
  .msgAuth { font-size:12px; text-align:center; min-height:16px; margin-bottom:6px; color:#f87171; }
  .msgAuth.ok { color:#6ee7b7; }
</style>
</head>
<body>

<!-- ===== AUTH SCREEN ===== -->
<div id="ecranAuth">
  <div class="carteAuth">
    <!-- Login -->
    <div id="vueLogin">
      <h2>🛡 CyberAI</h2>
      <input id="loginEmail" type="email" placeholder="Email">
      <input id="loginPass" type="password" placeholder="Password">
      <div class="msgAuth"></div>
      <button onclick="seConnecter()">Log in</button>
      <button class="lien" onclick="vue('register')">Create an account</button>
      <button class="lien" onclick="vue('forgot')">Forgot password?</button>
    </div>
    <!-- Register -->
    <div id="vueRegister" style="display:none">
      <h2>Create an account</h2>
      <input id="regEmail" type="email" placeholder="Email">
      <input id="regPass" type="password" placeholder="Password (min 8, 1 upper, 1 digit, 1 special)">
      <div class="msgAuth"></div>
      <button onclick="sInscrire()">Sign up</button>
      <button class="lien" onclick="vue('login')">Back to login</button>
    </div>
    <!-- Code verification -->
    <div id="vueVerify" style="display:none">
      <h2>Email verification</h2>
      <p class="noteAuth">6-digit code sent to <b id="verifyEmail"></b></p>
      <input id="verifyCode" type="text" maxlength="6" placeholder="123456" style="text-align:center;letter-spacing:6px">
      <div class="msgAuth"></div>
      <button onclick="verifier()">Confirm</button>
      <button class="lien" onclick="renvoyerCode()">Resend code</button>
    </div>
    <!-- Forgot password : step 1 (email) -->
    <div id="vueForgot" style="display:none">
      <h2>Forgot password?</h2>
      <p class="noteAuth">Enter your email — a 6-digit reset code will be sent (valid 10 minutes).</p>
      <input id="fpEmail" type="email" placeholder="Your email">
      <div class="msgAuth"></div>
      <button onclick="envoyerCodeReset()">Send reset code</button>
      <button class="lien" onclick="vue('login')">Back to login</button>
    </div>
    <!-- Forgot password : step 2 (code + new password) -->
    <div id="vueReset" style="display:none">
      <h2>Reset password</h2>
      <p class="noteAuth">Reset requested for <b id="resetEmail"></b>. If no code arrives, email delivery may be unavailable.</p>
      <input id="resetCode" type="text" maxlength="6" placeholder="123456" style="text-align:center;letter-spacing:6px">
      <input id="resetPass" type="password" placeholder="New password (min 8, 1 upper, 1 digit, 1 special)">
      <div class="msgAuth"></div>
      <button onclick="confirmerReset()">Reset password</button>
      <button class="lien" onclick="renvoyerCodeReset()">Resend code</button>
    </div>
  </div>
</div>

<!-- ===== APP ===== -->
<div id="sidebar">
  <header><h1>🛡 CyberAI</h1><button id="btnNouveau">＋ New conversation</button></header>
  <div id="userbar">
    <span class="email" id="userEmail"></span>
    <div>
      <button onclick="changerCompte()" title="Use another account">🔄</button>
      <button onclick="seDeconnecter()" title="Log out">🚪</button>
    </div>
  </div>
  <div id="liste"><div class="vide">No conversations yet</div></div>
</div>

<div id="main">
  <div id="header">💬 <b id="titreConv">New conversation</b></div>
  <div id="messages"><div class="vide">Type your first message to get started</div></div>
  <div id="etat"></div>
  <div id="saisie">
    <input id="imageFile" type="file" accept="image/*">
    <button id="btnImage" type="button" title="Attach an image">📎 Image</button>
    <span id="imageName"></span>
    <textarea id="input" rows="2" placeholder="Message CyberAI... (Enter to send, Shift+Enter for a new line)"></textarea>
    <button id="btnEnvoyer">➤</button>
  </div>
</div>

<script>
let currentId = null;
let TOKEN = localStorage.getItem('cyberai_token');

// ---------- API with token ----------
async function api(url, options) {
  const isForm = options && options.body instanceof FormData;
  const headers = isForm ? {} : { 'Content-Type': 'application/json' };
  if (TOKEN) headers['Authorization'] = 'Bearer ' + TOKEN;
  const r = await fetch(url, { headers, ...options });
  if (r.status === 401) { deconnexionLocale(); throw new Error('Session expired'); }
  if (!r.ok) {
    let detail = 'HTTP ' + r.status;
    try { detail = (await r.json()).detail || detail; } catch (e) {}
    throw new Error(detail);
  }
  return r.json();
}

// ---------- AUTH UI ----------
function vue(nom) {
  ['Login','Register','Verify','Forgot','Reset'].forEach(v =>
    document.getElementById('vue'+v).style.display = 'none');
  document.getElementById('vue' + nom.charAt(0).toUpperCase() + nom.slice(1)).style.display = 'block';
  const el = document.querySelector('#vue' + nom.charAt(0).toUpperCase() + nom.slice(1) + ' .msgAuth');
  el.textContent = ''; el.className = 'msgAuth';
}
function erreurAuth(msg) {
  const el = document.querySelector('#ecranAuth .carteAuth > div:not([style*="display: none"]) .msgAuth');
  if (!el) return;
  el.textContent = msg;
  el.className = msg.indexOf('✅') === 0 ? 'msgAuth ok' : 'msgAuth';
}

async function seConnecter() {
  try {
    const d = await api('/auth/login', { method:'POST', body: JSON.stringify({
      email: document.getElementById('loginEmail').value.trim(),
      password: document.getElementById('loginPass').value }) });
    TOKEN = d.token;
    localStorage.setItem('cyberai_token', TOKEN);
    demarrerApp();
  } catch (e) { erreurAuth(e.message); }
}

let emailEnCours = '';
async function sInscrire() {
  try {
    emailEnCours = document.getElementById('regEmail').value.trim();
    await api('/auth/register', { method:'POST', body: JSON.stringify({
      email: emailEnCours, password: document.getElementById('regPass').value }) });
    document.getElementById('verifyEmail').textContent = emailEnCours;
    vue('verify');
  } catch (e) { erreurAuth(e.message); }
}

async function verifier() {
  try {
    const d = await api('/auth/verify', { method:'POST', body: JSON.stringify({
      email: emailEnCours, code: document.getElementById('verifyCode').value.trim() }) });
    TOKEN = d.token;
    localStorage.setItem('cyberai_token', TOKEN);
    demarrerApp();
  } catch (e) { erreurAuth(e.message); }
}

async function renvoyerCode() {
  try {
    await api('/auth/resend', { method:'POST', body: JSON.stringify({ email: emailEnCours }) });
    erreurAuth('✅ New code sent');
  } catch (e) { erreurAuth(e.message); }
}

// ---------- FORGOT PASSWORD ----------
let emailReset = '';

async function envoyerCodeReset() {
  try {
    emailReset = document.getElementById('fpEmail').value.trim();
    await api('/auth/forgot-password', { method:'POST', body: JSON.stringify({ email: emailReset }) });
    document.getElementById('resetEmail').textContent = emailReset;
    vue('reset');
  } catch (e) { erreurAuth(e.message); }
}

async function confirmerReset() {
  try {
    const d = await api('/auth/reset-password', { method:'POST', body: JSON.stringify({
      email: emailReset,
      code: document.getElementById('resetCode').value.trim(),
      new_password: document.getElementById('resetPass').value }) });
    vue('login');
    erreurAuth('✅ ' + d.message);
  } catch (e) { erreurAuth(e.message); }
}

async function renvoyerCodeReset() {
  try {
    await api('/auth/forgot-password', { method:'POST', body: JSON.stringify({ email: emailReset }) });
    erreurAuth('✅ Request processed. If no code arrives, email delivery may be unavailable.');
  } catch (e) { erreurAuth(e.message); }
}

// ---------- logout ----------
function deconnexionLocale() {
  TOKEN = null;
  currentId = null;                      // ← oublier la conversation en cours
  localStorage.removeItem('cyberai_token');
  viderMessages();                       // ← vider les messages du compte précédent
  setTitre('New conversation');
  document.getElementById('liste').innerHTML = '<div class="vide">No conversations yet</div>';
  document.getElementById('ecranAuth').style.display = 'flex';
  vue('login');
}

async function seDeconnecter() {
  try { await api('/auth/logout', { method:'POST' }); } catch (e) {}
  deconnexionLocale();
}

function changerCompte() {
  if (confirm('Log out to use another account?')) seDeconnecter();
}

async function demarrerApp() {
  try {
    const moi = await api('/auth/me');
    document.getElementById('userEmail').textContent = moi.email;
    document.getElementById('ecranAuth').style.display = 'none';
    chargerConversations();
  } catch (e) { /* 401 already handled by api() */ }
}

// ---------- interface ----------
function tempsRelatif(ts) {
  const s = Math.floor(Date.now() / 1000 - ts);
  if (s < 60) return "just now";
  if (s < 3600) return Math.floor(s / 60) + ' min';
  if (s < 86400) return Math.floor(s / 3600) + ' h';
  return Math.floor(s / 86400) + ' d';
}
function echapper(t) { const d = document.createElement('div'); d.textContent = t; return d.innerHTML; }
function rendreMarkdown(t) {
  let x = echapper(t);
  x = x.replace(/```([\s\S]*?)```/g, '<pre><code>$1</code></pre>');
  x = x.replace(/`([^`\n]+)`/g, '<code>$1</code>');
  x = x.replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>');
  return x;
}
function addMessage(role, contenu) {
  const zone = document.getElementById('messages');
  const vide = zone.querySelector('.vide');
  if (vide) vide.remove();
  const div = document.createElement('div');
  div.className = 'msg ' + role;
  div.innerHTML = rendreMarkdown(contenu);
  zone.appendChild(div);
  zone.scrollTop = zone.scrollHeight;
}
function viderMessages() { document.getElementById('messages').innerHTML = '<div class="vide">Type your first message to get started.</div>'; }
function setTitre(t) { document.getElementById('titreConv').textContent = t || 'New conversation'; }

async function chargerConversations() {
  try {
    const liste = await api('/api/conversations');
    const zone = document.getElementById('liste');
    zone.innerHTML = '';
    if (!liste.length) { zone.innerHTML = '<div class="vide">No conversations yet</div>'; return; }
    liste.forEach(c => {
      const d = document.createElement('div');
      d.className = 'conv' + (c.id === currentId ? ' active' : '');
      d.innerHTML = '<span class="titre">' + echapper(c.titre) + '</span>' +
                    '<span class="meta">' + tempsRelatif(c.updated_at) + '</span>' +
                    '<button class="del" title="Delete">🗑</button>';
      d.onclick = () => ouvrirConversation(c.id);
      d.querySelector('.del').onclick = (e) => supprimerConversation(c.id, e);
      zone.appendChild(d);
    });
  } catch (e) { console.error(e); }
}
async function ouvrirConversation(id) {
  try {
    const conv = await api('/api/conversations/' + id);
    currentId = id; viderMessages();
    conv.messages.forEach(m => addMessage(m.role, m.content));
    setTitre(conv.titre); chargerConversations();
  } catch (e) { console.error(e); }
}
async function supprimerConversation(id, ev) {
  ev.stopPropagation();
  if (!confirm('Permanently delete this conversation?')) return;
  await api('/api/conversations/' + id, { method: 'DELETE' });
  if (currentId === id) nouveauChat(); else chargerConversations();
}
function nouveauChat() { currentId = null; viderMessages(); setTitre('New conversation'); chargerConversations(); document.getElementById('input').focus(); }

async function envoyer() {
  const input = document.getElementById('input');
  const btn = document.getElementById('btnEnvoyer');
  const image = document.getElementById('imageFile').files[0] || null;
  const msg = input.value.trim();
  if ((!msg && !image) || btn.disabled) return;
  const prompt = msg || 'Describe this image and answer based on what you can see.';
  btn.disabled = true;
  document.getElementById('etat').textContent = '⏳ Thinking…';
  addMessage('user', prompt + (image ? '\n[Image attached: ' + image.name + ']' : ''));
  input.value = '';
  try {
    if (!currentId) { const r = await api('/api/conversations', { method: 'POST' }); currentId = r.id; }
    let r;
    if (image) {
      const form = new FormData();
      form.append('file', image);
      form.append('message', prompt);
      form.append('conversation_id', currentId);
      r = await api('/chat_with_image', { method:'POST', body:form });
    } else {
      r = await api('/chat', { method:'POST', body: JSON.stringify({ message: prompt, conversation_id: currentId }) });
    }
    addMessage('assistant', r.reponse);
    document.getElementById('etat').textContent = '';
    if (image) {
      document.getElementById('imageFile').value = '';
      document.getElementById('imageName').textContent = '';
    }
    chargerConversations();
  } catch (e) {
    addMessage('assistant', '⚠️ Error: ' + e.message);
    document.getElementById('etat').textContent = '';
  } finally { btn.disabled = false; input.focus(); }
}

// ---------- events ----------
document.getElementById('btnEnvoyer').onclick = envoyer;
document.getElementById('btnImage').onclick = () => document.getElementById('imageFile').click();
document.getElementById('imageFile').addEventListener('change', (e) => {
  const image = e.target.files[0] || null;
  document.getElementById('imageName').textContent = image ? image.name : '';
});
document.getElementById('btnNouveau').onclick = nouveauChat;
document.getElementById('input').addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); envoyer(); }
});

// ---------- startup: active session? ----------
if (TOKEN) demarrerApp();
</script>
</body>
</html>""")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host=CONFIG.api_host, port=CONFIG.api_port, reload=True)
