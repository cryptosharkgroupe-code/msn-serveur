#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MSN — Serveur (v2)
==================
Serveur API du projet MSN, écrit UNIQUEMENT avec la bibliothèque standard
Python (http.server + sqlite3). Aucune dépendance externe.

Lancement :
    py server.py            (Windows)
    python3 server.py       (Linux / macOS)
Port par défaut : 8787 (variable d'environnement MSN_PORT pour changer).
Écoute par défaut : 0.0.0.0 (variable MSN_HOST ; en production derrière
nginx, mettre MSN_HOST=127.0.0.1 — voir deploy/DEPLOIEMENT.md).
Base de données : msn.db, créée automatiquement à côté de ce fichier.

Envoi RÉEL des codes de vérification (variables d'environnement, jamais
codées en dur) :
  E-mail (SMTP) : SMTP_HOST, SMTP_PORT (défaut 587), SMTP_USER, SMTP_PASS,
                  SMTP_FROM
  SMS (Twilio)  : TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM
Si aucun canal n'est configuré, les demandes de code sont REFUSÉES
(erreur 503) : il n'y a aucun mode démo. Exception unique : le compte
de revue des boutiques (code fixe, voir plus bas). La variable
MSN_DEBUG_CODE=1, réservée aux tests automatisés et jamais utilisée
en production, fait renvoyer le code dans la réponse pour ces tests.

Sécurité :
  - Mots de passe : PBKDF2-HMAC-SHA256 (200 000 itérations, sel aléatoire),
    jamais stockés ni journalisés en clair.
  - Codes : 6 chiffres, valables 10 minutes, 5 essais maximum.
  - Connexion (solution 3) : code demandé uniquement si l'identifiant
    d'appareil est inconnu pour ce compte.
  - Sessions : jetons aléatoires (secrets.token_urlsafe), stockés en base.
  - Modération automatique (exigence UGC des boutiques) : liste de termes
    interdits appliquée AVANT publication aux pseudos, messages privés,
    messages de groupe et commentaires de live. Le texte est normalisé
    (minuscules, accents retirés, leetspeak converti, lettres répétées
    réduites) pour limiter les contournements évidents. Chaque refus est
    journalisé dans la table moderation_events et dans la console.
"""
import hashlib
import json
import os
import re
import secrets
import smtplib
import sqlite3
import sys
import time
import unicodedata
import urllib.parse
import urllib.request
from base64 import b64encode
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

def _charger_fichier_env():
    """Charge le fichier msn.env situé à côté de ce serveur dans
    l'environnement : sur le PC de la propriétaire, ce fichier est la
    source de vérité des réglages (port, compte de revue, compte
    administrateur). Sans fichier (déploiement classique), aucun effet :
    les variables d'environnement du système s'appliquent."""
    chemin = os.path.join(BASE_DIR, "msn.env")
    try:
        with open(chemin, "r", encoding="utf-8") as f:
            for ligne in f:
                ligne = ligne.strip()
                if not ligne or ligne.startswith("#") or "=" not in ligne:
                    continue
                cle, val = ligne.split("=", 1)
                os.environ[cle.strip()] = val.strip()
    except FileNotFoundError:
        pass

_charger_fichier_env()
DB_PATH = os.path.join(BASE_DIR, "msn.db")
PORT = int(os.environ.get("PORT") or os.environ.get("MSN_PORT", "8787"))
HOST = os.environ.get("MSN_HOST", "0.0.0.0")
# Compte de revue des boutiques (App Store / Google Play) : si ces deux
# variables sont définies, le compte dont l'e-mail est MSN_REVIEW_EMAIL
# peut valider son code de vérification avec MSN_REVIEW_CODE (fixe),
# pour que les équipes de revue puissent se connecter sans recevoir de
# SMS. Aucun autre compte n'est concerné. Vide = désactivé.
REVIEW_EMAIL = os.environ.get("MSN_REVIEW_EMAIL", "")
REVIEW_CODE = os.environ.get("MSN_REVIEW_CODE", "")
# Compte administrateur de la propriétaire : le compte créé avec
# MSN_ADMIN_EMAIL reçoit les droits d'administration (liste des comptes,
# signalements, bannissement). Comme le compte de revue, il peut valider
# son code de vérification avec MSN_ADMIN_CODE (fixe), ce qui permet de
# le créer même sans canal SMS configuré. Vide = désactivé.
ADMIN_EMAIL = os.environ.get("MSN_ADMIN_EMAIL", "")
ADMIN_CODE = os.environ.get("MSN_ADMIN_CODE", "")
REVIEW_PASSWORD = os.environ.get("MSN_REVIEW_PASSWORD", "")
REVIEW_PSEUDO = os.environ.get("MSN_REVIEW_PSEUDO", "RevueMSN")
REVIEW_PHONE = os.environ.get("MSN_REVIEW_PHONE", "+33600000001")
ADMIN_PASSWORD = os.environ.get("MSN_ADMIN_PASSWORD", "")
ADMIN_PSEUDO = os.environ.get("MSN_ADMIN_PSEUDO", "Lina")
ADMIN_PHONE = os.environ.get("MSN_ADMIN_PHONE", "+33600000002")
CODE_TTL = 600          # 10 minutes
AGE_MINIMUM = 13        # âge minimum d'inscription : 13 ans
AGE_PARENTAL = 15       # de 13 à 15 ans : autorisation parentale certifiée exigée
CODE_MAX_ATTEMPTS = 5

# ---------------------------------------------------------------- base ----
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = db()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        pseudo TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        phone TEXT NOT NULL,
        pass_hash TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        birthdate TEXT
    );
    CREATE TABLE IF NOT EXISTS devices(
        user_id INTEGER NOT NULL,
        device_id TEXT NOT NULL,
        PRIMARY KEY(user_id, device_id)
    );
    CREATE TABLE IF NOT EXISTS sessions(
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS pending(
        id TEXT PRIMARY KEY,
        purpose TEXT NOT NULL,           -- 'register' ou 'login'
        code TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        expires_at INTEGER NOT NULL,
        payload TEXT NOT NULL            -- JSON
    );
    CREATE TABLE IF NOT EXISTS messages(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        from_id INTEGER NOT NULL,
        to_id INTEGER NOT NULL,
        text TEXT NOT NULL,
        ts INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS groups_tbl(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        owner_id INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS group_members(
        group_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        PRIMARY KEY(group_id, user_id)
    );
    CREATE TABLE IF NOT EXISTS group_messages(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        group_id INTEGER NOT NULL,
        from_id INTEGER NOT NULL,
        text TEXT NOT NULL,
        ts INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS live_comments(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        room TEXT NOT NULL,
        user_id INTEGER NOT NULL,
        pseudo TEXT NOT NULL,
        text TEXT NOT NULL,
        ts INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS capture_reports(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        type TEXT NOT NULL,
        ts INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS reports(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        reporter_id INTEGER NOT NULL,
        reported_id INTEGER NOT NULL,
        reason TEXT,
        ts INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS blocks(
        user_id INTEGER NOT NULL,
        blocked_id INTEGER NOT NULL,
        PRIMARY KEY(user_id, blocked_id)
    );
    CREATE TABLE IF NOT EXISTS moderation_events(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        context TEXT NOT NULL,
        term TEXT NOT NULL,
        ts INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS signals(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        from_id INTEGER NOT NULL,
        to_id INTEGER NOT NULL,
        kind TEXT NOT NULL,
        data TEXT NOT NULL,
        ts INTEGER NOT NULL,
        delivered INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS stories(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        text TEXT NOT NULL,
        music TEXT NOT NULL DEFAULT '',
        ts INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS ghost_pairs(
        user_id INTEGER NOT NULL,
        target_id INTEGER NOT NULL,
        PRIMARY KEY(user_id, target_id)
    );
    CREATE TABLE IF NOT EXISTS banned_terms(
        term TEXT PRIMARY KEY,
        norm TEXT NOT NULL,
        ts INTEGER NOT NULL
    );
    """)
    # Migration : colonne birthdate (porte d'âge 15+), pour les bases
    # créées avant son introduction.
    cols = [r[1] for r in conn.execute("PRAGMA table_info(users)")]
    if "birthdate" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN birthdate TEXT")
    # Migration v2.4 : bannissement et rôle administrateur.
    if "banned" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN banned"
                     " INTEGER NOT NULL DEFAULT 0")
    if "is_admin" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN is_admin"
                     " INTEGER NOT NULL DEFAULT 0")
    # Migration v2.6 : validation des inscriptions par la créatrice.
    if "approved" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN approved"
                     " INTEGER NOT NULL DEFAULT 1")
    if "reg_device" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN reg_device"
                     " TEXT DEFAULT ''")
    conn.execute("""
    CREATE TABLE IF NOT EXISTS access_requests(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        device_id TEXT NOT NULL,
        ts INTEGER NOT NULL,
        UNIQUE(user_id, device_id)
    );
    """)
    # Promotion du compte administrateur déclaré (idempotent) : le
    # compte créatrice est aussi validé d'office — sinon, si son
    # inscription a été créée avant la déclaration, elle resterait
    # bloquée à sa propre porte.
    if ADMIN_EMAIL:
        conn.execute("UPDATE users SET is_admin=1, approved=1"
                     " WHERE lower(email)=lower(?)",
                     (ADMIN_EMAIL.strip(),))
        # Son appareil d'inscription devient de confiance : elle
        # n'aura pas à saisir son code administrateur chez elle.
        conn.execute("INSERT OR IGNORE INTO devices(user_id,device_id)"
                     " SELECT id, reg_device FROM users"
                     " WHERE lower(email)=lower(?) AND reg_device<>''",
                     (ADMIN_EMAIL.strip(),))
    # Amorçage de la liste des termes interdits : au premier démarrage,
    # la table reçoit la liste intégrée ; ensuite, elle se gère depuis
    # le panneau d'administration et n'est plus jamais réécrasée.
    n = conn.execute("SELECT COUNT(*) FROM banned_terms").fetchone()[0]
    if n == 0:
        conn.executemany(
            "INSERT OR IGNORE INTO banned_terms(term,norm,ts) VALUES(?,?,?)",
            [(t, _normaliser(t), int(time.time())) for t in TERMES_INTERDITS])
    conn.commit()
    conn.close()

def amorcer_comptes():
    """Crée, s'ils sont absents, les comptes de revue et d'administration
    à partir de l'environnement (hébergement à disque éphémère : la base
    peut repartir de zéro à chaque redémarrage, les comptes vitaux sont
    donc resemés au démarrage). Idempotent : ne touche jamais un compte
    existant. Aucun mot de passe n'est journalisé."""
    conn = db()
    try:
        if REVIEW_EMAIL and REVIEW_PASSWORD:
            row = conn.execute("SELECT id FROM users WHERE lower(email)=lower(?)",
                               (REVIEW_EMAIL.strip(),)).fetchone()
            if not row:
                conn.execute(
                    "INSERT INTO users(pseudo,email,phone,pass_hash,created_at,"
                    "birthdate,approved,reg_device) VALUES(?,?,?,?,?,?,1,?)",
                    (REVIEW_PSEUDO, REVIEW_EMAIL.strip().lower(), REVIEW_PHONE,
                     hash_password(REVIEW_PASSWORD), int(time.time()),
                     "1990-01-01", "amorce-demarrage"))
                print("Amorçage : compte de revue créé.")
        if ADMIN_EMAIL and ADMIN_PASSWORD:
            row = conn.execute("SELECT id FROM users WHERE lower(email)=lower(?)",
                               (ADMIN_EMAIL.strip(),)).fetchone()
            if not row:
                cur = conn.execute(
                    "INSERT INTO users(pseudo,email,phone,pass_hash,created_at,"
                    "birthdate,approved,reg_device) VALUES(?,?,?,?,?,?,1,?)",
                    (ADMIN_PSEUDO, ADMIN_EMAIL.strip().lower(), ADMIN_PHONE,
                     hash_password(ADMIN_PASSWORD), int(time.time()),
                     "1990-01-01", "amorce-demarrage"))
                conn.execute("UPDATE users SET is_admin=1 WHERE id=?",
                             (cur.lastrowid,))
                print("Amorçage : compte administratrice créé.")
        conn.commit()
    finally:
        conn.close()

# ------------------------------------------------------------ mots de passe
def hash_password(password):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return "pbkdf2$200000$%s$%s" % (salt.hex(), dk.hex())

def check_password(password, stored):
    try:
        _algo, iters, salt_hex, dk_hex = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                  bytes.fromhex(salt_hex), int(iters))
        return secrets.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False

def password_ok(pw):
    return (len(pw) >= 10 and any(c.isupper() for c in pw)
            and any(c.isdigit() for c in pw))

# ------------------------------------------------------------ envoi codes -
def send_email_code(email, code):
    host = os.environ.get("SMTP_HOST")
    if not host:
        return False
    port = int(os.environ.get("SMTP_PORT", "587"))
    user = os.environ.get("SMTP_USER", "")
    pwd = os.environ.get("SMTP_PASS", "")
    sender = os.environ.get("SMTP_FROM", user)
    msg = EmailMessage()
    msg["Subject"] = "M.S.N — votre code de vérification"
    msg["From"] = sender
    msg["To"] = email
    msg.set_content("Votre code de vérification M.S.N est : %s\n"
                    "Il est valable 10 minutes." % code)
    with smtplib.SMTP(host, port, timeout=20) as s:
        s.starttls()
        if user:
            s.login(user, pwd)
        s.send_message(msg)
    return True

def send_sms_code(phone, code):
    sid = os.environ.get("TWILIO_ACCOUNT_SID")
    token = os.environ.get("TWILIO_AUTH_TOKEN")
    sender = os.environ.get("TWILIO_FROM")
    if not (sid and token and sender):
        return False
    url = "https://api.twilio.com/2010-04-01/Accounts/%s/Messages.json" % sid
    data = urllib.parse.urlencode({
        "To": phone, "From": sender,
        "Body": "M.S.N — votre code de vérification : %s (valable 10 min)" % code,
    }).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    auth = b64encode(("%s:%s" % (sid, token)).encode("utf-8")).decode("ascii")
    req.add_header("Authorization", "Basic " + auth)
    with urllib.request.urlopen(req, timeout=20) as resp:
        resp.read()
    return True

def send_code(email, phone, code):
    """Envoie le code par les canaux configurés.
    Retourne True si au moins un canal RÉEL a été utilisé, False si on est
    si aucun canal n'est configuré (la demande sera alors refusée)."""
    sent = False
    try:
        sent = send_email_code(email, code) or sent
    except Exception as e:
        print("[MSN] Erreur envoi e-mail : %s" % e, flush=True)
    try:
        sent = send_sms_code(phone, code) or sent
    except Exception as e:
        print("[MSN] Erreur envoi SMS : %s" % e, flush=True)
    if not sent:
        print("[CODES] Aucun canal d'envoi configuré (ni e-mail ni SMS) — "
              "code non envoyé pour %s / %s." % (email, phone), flush=True)
    return sent

# ------------------------------------------------------------ utilitaires -
def normaliser_tel(t):
    """Forme canonique d'un numéro, pour la règle « un numéro = un
    compte » : supprime espaces/tirets/points, 00 devient +, et un
    numéro français de 10 chiffres commençant par 0 devient +33…"""
    n = re.sub(r"[\s.\-()]", "", str(t or ""))
    if n.startswith("00"):
        n = "+" + n[2:]
    if re.fullmatch(r"0\d{9}", n):
        n = "+33" + n[1:]
    return n


def telephone_deja_utilise(conn, phone):
    cible = normaliser_tel(phone)
    if not cible:
        return False
    for r in conn.execute("SELECT phone FROM users"):
        if normaliser_tel(r["phone"]) == cible:
            return True
    return False


def est_auto_approuve(email):
    """Comptes validés d'office : le compte de revue Apple et le compte
    administrateur déclaré — sinon le vérifieur Apple et la créatrice
    seraient bloqués par leur propre porte."""
    e = (email or "").strip().lower()
    for ref in (REVIEW_EMAIL, ADMIN_EMAIL):
        if ref and e == ref.strip().lower():
            return True
    return False


def canal_code_disponible():
    """Un code peut-il être envoyé (e-mail SMTP ou SMS Twilio) ?"""
    return bool(os.environ.get("SMTP_HOST")
                or os.environ.get("TWILIO_ACCOUNT_SID"))


def age_years(birthdate):
    """Âge en années révolues pour une date AAAA-MM-JJ, ou None si la
    date est illisible ou absente."""
    try:
        y, m, d = (int(x) for x in (birthdate or "").split("-"))
        if y < 1900 or not (1 <= m <= 12) or not (1 <= d <= 31):
            return None
        tt = time.localtime()
        return tt.tm_year - y - ((tt.tm_mon, tt.tm_mday) < (m, d))
    except Exception:
        return None

def age_ok(birthdate):
    """True si la date de naissance donne au moins AGE_MINIMUM ans
    aujourd'hui. Date illisible ou absente = refus."""
    a = age_years(birthdate)
    return a is not None and a >= AGE_MINIMUM


def new_pending(purpose, payload):
    code = "%06d" % secrets.randbelow(1000000)
    pid = secrets.token_urlsafe(18)
    real = send_code(payload.get("email", ""), payload.get("phone", ""), code)
    debug = os.environ.get("MSN_DEBUG_CODE") == "1"
    review = bool(REVIEW_EMAIL) and \
        (payload.get("email", "") or "").strip().lower() == REVIEW_EMAIL.strip().lower()
    admin = bool(ADMIN_EMAIL) and \
        (payload.get("email", "") or "").strip().lower() == ADMIN_EMAIL.strip().lower()
    if not real and not debug and not review and not admin:
        # Aucun canal d'envoi : pas de mode démo, la demande est refusée.
        return None, None
    conn = db()
    conn.execute("INSERT INTO pending(id,purpose,code,attempts,expires_at,payload)"
                 " VALUES(?,?,?,0,?,?)",
                 (pid, purpose, code, int(time.time()) + CODE_TTL,
                  json.dumps(payload)))
    conn.commit()
    conn.close()
    return pid, (code if (debug and not real) else None)

def make_session(user_id):
    token = secrets.token_urlsafe(32)
    conn = db()
    conn.execute("INSERT INTO sessions(token,user_id,created_at) VALUES(?,?,?)",
                 (token, user_id, int(time.time())))
    conn.commit()
    conn.close()
    return token

def public_user(row):
    keys = row.keys()
    return {"id": row["id"], "pseudo": row["pseudo"],
            "email": row["email"], "phone": row["phone"],
            "is_admin": bool(row["is_admin"]) if "is_admin" in keys else False}

# ------------------------------------------------- modération automatique -
# Liste de termes interdits (insultes, grossièretés, termes sexuels
# explicites, propos haineux, incitation à l'automutilation). Le
# propriétaire peut l'allonger ou la réduire ici : c'est LA liste de
# référence, appliquée telle quelle après normalisation.
TERMES_INTERDITS = [
    # français
    "putain", "pute", "putes", "salope", "salopes", "connard", "connards",
    "connasse", "encule", "enculer", "merde", "bordel", "foutre",
    "nique", "niquer", "bite", "bites", "couille", "couilles",
    "batard", "batarde", "pede", "tapette", "negre", "bougnoule",
    "youpin", "garce", "salaud", "porno",
    "pornographie", "suicide toi", "tue toi", "va te suicider",
    # anglais
    "fuck", "fucking", "shit", "bitch", "bitches", "bastard", "asshole",
    "dick", "pussy", "nigger", "nigga", "faggot", "whore", "slut",
    "cunt", "kill yourself",
]

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
                       "7": "t", "@": "a", "$": "s"})

def _normaliser(txt):
    """Minuscules, accents retirés, leetspeak converti, lettres répétées
    réduites à une seule (la même règle est appliquée aux termes)."""
    txt = unicodedata.normalize("NFKD", (txt or "").lower())
    txt = "".join(c for c in txt if not unicodedata.combining(c))
    txt = txt.translate(_LEET)
    txt = re.sub(r"(.)\1+", r"\1", txt)
    return txt

_TERMES_NORM = [(_normaliser(t), t) for t in TERMES_INTERDITS]

# Liste réellement appliquée par le filtre : celle de la base
# (table banned_terms), rechargée au démarrage et après chaque
# modification par l'administration. Repli : la liste intégrée.
_TERMES_ACTIFS = list(_TERMES_NORM)

def _recharger_termes():
    global _TERMES_ACTIFS
    try:
        conn = db()
        rows = conn.execute(
            "SELECT term, norm FROM banned_terms ORDER BY term").fetchall()
        conn.close()
        if rows:
            _TERMES_ACTIFS = [(r["norm"], r["term"]) for r in rows]
    except Exception:
        pass

def terme_interdit(texte, strict=False):
    """Retourne le terme interdit détecté dans le texte, sinon None.
    Règles (texte et termes normalisés de la même façon) :
      - terme présent comme mot entier (« espèce de connard ») ;
      - terme en lettres isolées recollées (« p.u.t.e », « p u t e ») ;
      - expressions de plusieurs mots (« va te suicider »).
    Pas de recherche dans les mots recollés en général : « habites »
    contient « bites » et « réputé » contient « putes », ce sont des
    faux positifs prouvés aux tests. En mode strict (pseudos, textes
    très courts), la recherche dans le texte recollé est activée pour
    attraper aussi les termes soudés (« grossepute »)."""
    norm = _normaliser(texte)
    mots = re.findall(r"[a-z0-9]+", norm)
    phrase = " ".join(mots)
    recolle = "".join(mots)
    runs, cur = [], ""
    for mot in mots:
        if len(mot) == 1:
            cur += mot
        else:
            if len(cur) >= 3:
                runs.append(cur)
            cur = ""
    if len(cur) >= 3:
        runs.append(cur)
    for t_norm, t_orig in _TERMES_ACTIFS:
        if " " in t_norm:
            if t_norm in phrase:
                return t_orig
        elif t_norm in mots:
            return t_orig
        elif any(t_norm in r for r in runs):
            return t_orig
        elif strict and len(t_norm) >= 4 and t_norm in recolle:
            return t_orig
    return None

def refus_moderation(conn, user_id, context, terme):
    """Journalise un refus de modération (base + console)."""
    conn.execute("INSERT INTO moderation_events(user_id,context,term,ts)"
                 " VALUES(?,?,?,?)",
                 (user_id, context, terme, int(time.time())))
    conn.commit()
    print("[MODÉRATION] refus (%s) utilisateur=%s terme=%s"
          % (context, user_id, terme), flush=True)

# ------------------------------------------------------------ HTTP --------
class Handler(BaseHTTPRequestHandler):
    server_version = "MSN/2.3"

    # -- réponses --
    def _json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self._json(200, {"ok": True})

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b""
            return json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:
            return {}

    def _auth_user(self):
        auth = self.headers.get("Authorization") or ""
        if not auth.startswith("Bearer "):
            return None
        token = auth[7:].strip()
        conn = db()
        row = conn.execute(
            "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id "
            "WHERE s.token=?", (token,)).fetchone()
        conn.close()
        # Un compte banni perd immédiatement l'accès, même avec une
        # session encore ouverte.
        if row and "banned" in row.keys() and row["banned"]:
            return None
        if row and "approved" in row.keys() and not row["approved"]:
            return None
        return row

    def log_message(self, fmt, *args):  # journal plus discret
        sys.stderr.write("[MSN] %s\n" % (fmt % args))

    # -- routage --
    def _serve_static(self, name):
        """Sert une page de l'application (index et pages légales)
        depuis le dossier du serveur : la page est publique, seules
        les données de l'API exigent une session."""
        try:
            base = os.path.dirname(os.path.abspath(__file__))
            with open(os.path.join(base, name), "rb") as f:
                body = f.read()
        except Exception:
            return self._json(404, {"error": "Page introuvable."})
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path, qs = parsed.path, urllib.parse.parse_qs(parsed.query)
        if path == "/api/health":
            return self._json(200, {"ok": True, "service": "MSN server",
                                    "version": "2.7.1"})
        if path in ("/", "/index.html"):
            return self._serve_static("index.html")
        if path in ("/confidentialite.html", "/conditions.html",
                    "/assistance.html"):
            return self._serve_static(path.lstrip("/"))
        user = self._auth_user()
        if not user:
            return self._json(401, {"error": "Session invalide ou absente."})
        conn = db()
        if path == "/api/me":
            conn.close()
            return self._json(200, {"user": public_user(user)})
        if path in ("/api/admin/users", "/api/admin/reports", "/api/admin/terms", "/api/admin/requests"):
            if not ("is_admin" in user.keys() and user["is_admin"]):
                conn.close()
                return self._json(403, {"error": "Accès réservé à "
                                        "l'administration."})
            if path == "/api/admin/users":
                rows = conn.execute(
                    "SELECT u.*, "
                    "(SELECT COUNT(*) FROM reports r WHERE r.reported_id=u.id)"
                    " AS nb_reports, "
                    "(SELECT COUNT(*) FROM capture_reports c WHERE c.user_id=u.id)"
                    " AS nb_captures "
                    "FROM users u ORDER BY u.created_at").fetchall()
                conn.close()
                return self._json(200, {"users": [
                    {"id": r["id"], "pseudo": r["pseudo"],
                     "email": r["email"], "phone": r["phone"],
                     "birthdate": r["birthdate"],
                     "created_at": r["created_at"],
                     "banned": bool(r["banned"]),
                     "is_admin": bool(r["is_admin"]),
                     "approved": bool(r["approved"]) if "approved" in r.keys() else True,
                     "nb_reports": r["nb_reports"],
                     "nb_captures": r["nb_captures"]} for r in rows]})
            if path == "/api/admin/terms":
                rows = conn.execute(
                    "SELECT term FROM banned_terms ORDER BY term").fetchall()
                conn.close()
                terms = [r["term"] for r in rows]
                return self._json(200, {"terms": terms, "count": len(terms)})
            if path == "/api/admin/requests":
                regs = conn.execute(
                    "SELECT id,pseudo,email,phone,birthdate,created_at"
                    " FROM users WHERE approved=0 ORDER BY created_at").fetchall()
                accs = conn.execute(
                    "SELECT a.id AS req_id, a.user_id, a.device_id, a.ts,"
                    " u.pseudo AS pseudo, u.email AS email"
                    " FROM access_requests a JOIN users u ON u.id=a.user_id"
                    " ORDER BY a.ts").fetchall()
                conn.close()
                return self._json(200, {
                    "registrations": [dict(r) for r in regs],
                    "access": [dict(r) for r in accs]})
            rows = conn.execute(
                "SELECT r.id, r.reason, r.ts, a.pseudo AS reporter, "
                "b.pseudo AS reported, b.id AS reported_id "
                "FROM reports r JOIN users a ON a.id=r.reporter_id "
                "JOIN users b ON b.id=r.reported_id "
                "ORDER BY r.id DESC LIMIT 100").fetchall()
            events = conn.execute(
                "SELECT e.id, e.context, e.term, e.ts, u.pseudo AS pseudo "
                "FROM moderation_events e LEFT JOIN users u ON u.id=e.user_id "
                "ORDER BY e.id DESC LIMIT 100").fetchall()
            conn.close()
            return self._json(200, {
                "reports": [
                    {"id": r["id"], "reason": r["reason"], "ts": r["ts"],
                     "reporter": r["reporter"], "reported": r["reported"],
                     "reported_id": r["reported_id"]} for r in rows],
                "moderation": [
                    {"id": e["id"], "context": e["context"],
                     "term": e["term"], "ts": e["ts"],
                     "pseudo": e["pseudo"]} for e in events]})
        if path == "/api/users":
            rows = conn.execute(
                "SELECT * FROM users WHERE id<>? ORDER BY pseudo",
                (user["id"],)).fetchall()
            blocked = {r["blocked_id"] for r in conn.execute(
                "SELECT blocked_id FROM blocks WHERE user_id=?", (user["id"],))}
            conn.close()
            return self._json(200, {"users": [
                {"id": r["id"], "pseudo": r["pseudo"]}
                for r in rows if r["id"] not in blocked]})
        if path == "/api/messages":
            other = int(qs.get("with", ["0"])[0] or 0)
            rows = conn.execute(
                "SELECT * FROM messages WHERE (from_id=? AND to_id=?) OR "
                "(from_id=? AND to_id=?) ORDER BY id",
                (user["id"], other, other, user["id"])).fetchall()
            conn.close()
            return self._json(200, {"messages": [
                {"id": r["id"], "from": r["from_id"], "to": r["to_id"],
                 "text": r["text"], "ts": r["ts"]} for r in rows]})
        if path == "/api/groups":
            rows = conn.execute(
                "SELECT g.* FROM groups_tbl g JOIN group_members m "
                "ON m.group_id=g.id WHERE m.user_id=? ORDER BY g.id",
                (user["id"],)).fetchall()
            out = []
            for g in rows:
                mem = conn.execute(
                    "SELECT u.id,u.pseudo FROM group_members m JOIN users u "
                    "ON u.id=m.user_id WHERE m.group_id=?", (g["id"],)).fetchall()
                out.append({"id": g["id"], "name": g["name"],
                            "members": [{"id": m["id"], "pseudo": m["pseudo"]}
                                        for m in mem]})
            conn.close()
            return self._json(200, {"groups": out})
        if path.startswith("/api/groups/") and path.endswith("/messages"):
            gid = int(path.split("/")[3])
            member = conn.execute(
                "SELECT 1 FROM group_members WHERE group_id=? AND user_id=?",
                (gid, user["id"])).fetchone()
            if not member:
                conn.close()
                return self._json(403, {"error": "Vous n'êtes pas membre de ce groupe."})
            rows = conn.execute(
                "SELECT gm.*, u.pseudo FROM group_messages gm JOIN users u "
                "ON u.id=gm.from_id WHERE gm.group_id=? ORDER BY gm.id",
                (gid,)).fetchall()
            conn.close()
            return self._json(200, {"messages": [
                {"id": r["id"], "from": r["from_id"], "pseudo": r["pseudo"],
                 "text": r["text"], "ts": r["ts"]} for r in rows]})
        if path.startswith("/api/lives/") and path.endswith("/comments"):
            room = urllib.parse.unquote(path.split("/")[3])
            rows = conn.execute(
                "SELECT * FROM live_comments WHERE room=? ORDER BY id",
                (room,)).fetchall()
            conn.close()
            return self._json(200, {"comments": [
                {"id": r["id"], "pseudo": r["pseudo"], "text": r["text"],
                 "ts": r["ts"]} for r in rows]})
        if path == "/api/calls/signal":
            rows = conn.execute(
                "SELECT * FROM signals WHERE to_id=? AND delivered=0 ORDER BY id",
                (user["id"],)).fetchall()
            ids = [r["id"] for r in rows]
            if ids:
                conn.execute("UPDATE signals SET delivered=1 WHERE id IN (%s)"
                             % ",".join("?" * len(ids)), ids)
                conn.commit()
            conn.close()
            return self._json(200, {"signals": [
                {"id": r["id"], "from": r["from_id"], "kind": r["kind"],
                 "data": json.loads(r["data"])} for r in rows]})
        if path == "/api/stories":
            since = int(time.time()) - 86400  # stories de 24 h seulement
            rows = conn.execute(
                "SELECT s.id, s.user_id, u.pseudo, s.text, s.music, s.ts"
                " FROM stories s JOIN users u ON u.id = s.user_id"
                " WHERE s.ts > ? AND s.user_id NOT IN"
                " (SELECT blocked_id FROM blocks WHERE user_id=?)"
                " ORDER BY s.ts DESC", (since, user["id"])).fetchall()
            conn.close()
            return self._json(200, {"stories": [
                {"id": r["id"], "user_id": r["user_id"],
                 "pseudo": r["pseudo"], "text": r["text"],
                 "music": r["music"], "ts": r["ts"]} for r in rows]})
        if path == "/api/ghost":
            rows = conn.execute(
                "SELECT target_id FROM ghost_pairs WHERE user_id=?",
                (user["id"],)).fetchall()
            conn.close()
            return self._json(200, {"ghost": [r["target_id"] for r in rows]})
        conn.close()
        return self._json(404, {"error": "Route inconnue."})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        data = self._body()

        if path == "/api/register":
            pseudo = (data.get("pseudo") or "").strip()
            email = (data.get("email") or "").strip().lower()
            phone = (data.get("phone") or "").strip()
            password = data.get("password") or ""
            if len(pseudo) < 2:
                return self._json(400, {"error": "Pseudo trop court."})
            terme = terme_interdit(pseudo, strict=True)
            if terme:
                conn0 = db()
                refus_moderation(conn0, None, "pseudo", terme)
                conn0.close()
                return self._json(422, {"error": "Pseudo refusé par le "
                                        "filtre de modération automatique.",
                                        "moderation": True})
            if "@" not in email:
                return self._json(400, {"error": "E-mail invalide."})
            if len(phone.replace(" ", "").replace("+", "")) < 8:
                return self._json(400, {"error": "Numéro de téléphone invalide."})
            birthdate = (data.get("birthdate") or "").strip()
            age = age_years(birthdate)
            if age is None or age < AGE_MINIMUM:
                return self._json(400, {"error": "Inscription réservée aux 13 ans et plus : date de naissance manquante, invalide ou âge insuffisant."})
            if age < AGE_PARENTAL and data.get("parent_ok") is not True:
                return self._json(400, {"error": "Entre 13 et 15 ans, l'autorisation d'un parent est obligatoire pour créer un compte."})
            if not password_ok(password):
                return self._json(400, {"error": "Mot de passe trop faible : "
                                        "10 caractères minimum, majuscule et chiffre."})
            conn = db()
            exists = conn.execute("SELECT id FROM users WHERE email=?",
                                  (email,)).fetchone()
            conn.close()
            if exists:
                return self._json(409, {"error": "Un compte existe déjà avec cet e-mail."})
            conn = db()
            tel_pris = telephone_deja_utilise(conn, phone)
            conn.close()
            if tel_pris:
                return self._json(409, {"error": "Ce numéro de téléphone est déjà associé à un compte M.S.N : un seul compte par numéro."})
            # Validation par la créatrice : le compte est créé EN
            # ATTENTE, aucun code n'est envoyé (aucun tuyau externe).
            # Seuls le compte de revue Apple et le compte admin sont
            # validés d'office — sinon ils seraient bloqués par leur
            # propre porte.
            auto = est_auto_approuve(email)
            conn = db()
            cur = conn.execute(
                "INSERT INTO users(pseudo,email,phone,pass_hash,created_at,"
                "birthdate,approved,reg_device) VALUES(?,?,?,?,?,?,?,?)",
                (pseudo, email, phone, hash_password(password),
                 int(time.time()), birthdate, 1 if auto else 0,
                 data.get("device_id") or ""))
            uid = cur.lastrowid
            if auto and ADMIN_EMAIL and \
                    email == ADMIN_EMAIL.strip().lower():
                conn.execute("UPDATE users SET is_admin=1 WHERE id=?",
                             (uid,))
            if auto and data.get("device_id"):
                conn.execute("INSERT OR IGNORE INTO devices(user_id,device_id)"
                             " VALUES(?,?)", (uid, data["device_id"]))
            conn.commit()
            if auto:
                user = conn.execute("SELECT * FROM users WHERE id=?",
                                    (uid,)).fetchone()
                conn.close()
                return self._json(200, {"token": make_session(uid),
                                        "user": public_user(user),
                                        "auto_approved": True})
            conn.close()
            return self._json(200, {"pending_approval": True})

        if path == "/api/login":
            email = (data.get("email") or "").strip().lower()
            password = data.get("password") or ""
            device_id = data.get("device_id") or ""
            conn = db()
            user = conn.execute("SELECT * FROM users WHERE email=?",
                                (email,)).fetchone()
            if not user or not check_password(password, user["pass_hash"]):
                conn.close()
                return self._json(401, {"error": "E-mail ou mot de passe incorrect."})
            if "banned" in user.keys() and user["banned"]:
                conn.close()
                return self._json(403, {"error": "Ce compte a été suspendu "
                                        "par la modération."})
            if "approved" in user.keys() and not user["approved"]:
                conn.close()
                return self._json(403, {"error": "Ton inscription est en attente de validation par la créatrice de M.S.N.", "pending_approval": True})
            trusted = conn.execute(
                "SELECT 1 FROM devices WHERE user_id=? AND device_id=?",
                (user["id"], device_id)).fetchone()
            conn.close()
            if trusted:
                token = make_session(user["id"])
                return self._json(200, {"token": token, "user": public_user(user)})
            # Appareil inconnu : code de vérification si un canal existe
            # (ou compte à code fixe / mode débogage) ; sinon, la demande
            # part en validation manuelle chez la créatrice — aucun
            # tuyau externe, c'est elle qui ouvre la porte.
            peut_code = canal_code_disponible() or \
                est_auto_approuve(user["email"]) or \
                os.environ.get("MSN_DEBUG_CODE") == "1"
            if peut_code:
                payload = {"user_id": user["id"], "email": user["email"],
                           "phone": user["phone"], "device_id": device_id}
                pid, demo_code = new_pending("login", payload)
                if pid is None:
                    return self._json(503, {"error": "Envoi de code indisponible : aucun canal SMS/e-mail n'est configuré sur ce serveur."})
                return self._json(200, {"need_code": True, "pending_id": pid,
                                        "demo_code": demo_code,
                                        "expires_in": CODE_TTL})
            conn = db()
            conn.execute("INSERT OR IGNORE INTO access_requests"
                         "(user_id,device_id,ts) VALUES(?,?,?)",
                         (user["id"], device_id, int(time.time())))
            conn.commit(); conn.close()
            return self._json(403, {"error": "Nouvel appareil : ta demande de connexion a été envoyée à la créatrice de M.S.N, qui doit la valider.", "pending_approval": True})

        if path == "/api/verify":
            pid = data.get("pending_id") or ""
            code = (data.get("code") or "").strip()
            conn = db()
            row = conn.execute("SELECT * FROM pending WHERE id=?", (pid,)).fetchone()
            if not row:
                conn.close()
                return self._json(404, {"error": "Demande de vérification introuvable."})
            # Comptes à code fixe : le compte de revue des boutiques
            # (MSN_REVIEW_EMAIL / MSN_REVIEW_CODE) et le compte
            # administrateur de la propriétaire (MSN_ADMIN_EMAIL /
            # MSN_ADMIN_CODE). Le code fixe n'est accepté que pour
            # l'e-mail déclaré correspondant, jamais pour un autre.
            is_review = False
            pre = json.loads(row["payload"])
            mail = pre.get("email")
            if not mail and pre.get("user_id"):
                urow = conn.execute("SELECT email FROM users WHERE id=?",
                                    (pre["user_id"],)).fetchone()
                mail = urow["email"] if urow else None
            if mail:
                ml = mail.strip().lower()
                if REVIEW_EMAIL and REVIEW_CODE and code == REVIEW_CODE \
                        and ml == REVIEW_EMAIL.strip().lower():
                    is_review = True
                if ADMIN_EMAIL and ADMIN_CODE and code == ADMIN_CODE \
                        and ml == ADMIN_EMAIL.strip().lower():
                    is_review = True
            if not is_review:
                if row["expires_at"] < int(time.time()):
                    conn.execute("DELETE FROM pending WHERE id=?", (pid,))
                    conn.commit(); conn.close()
                    return self._json(410, {"error": "Code expiré, recommencez."})
                if row["attempts"] >= CODE_MAX_ATTEMPTS:
                    conn.close()
                    return self._json(429, {"error": "Trop d'essais, recommencez."})
                if code != row["code"]:
                    conn.execute("UPDATE pending SET attempts=attempts+1 WHERE id=?",
                                 (pid,))
                    conn.commit(); conn.close()
                    return self._json(400, {"error": "Code incorrect."})
            payload = json.loads(row["payload"])
            conn.execute("DELETE FROM pending WHERE id=?", (pid,))
            if row["purpose"] == "register":
                if telephone_deja_utilise(conn, payload["phone"]):
                    conn.commit(); conn.close()
                    return self._json(409, {"error": "Ce numéro de téléphone est déjà associé à un compte M.S.N : un seul compte par numéro."})
                cur = conn.execute(
                    "INSERT INTO users(pseudo,email,phone,pass_hash,created_at,birthdate)"
                    " VALUES(?,?,?,?,?,?)",
                    (payload["pseudo"], payload["email"], payload["phone"],
                     payload["pass_hash"], int(time.time()),
                     payload.get("birthdate", "")))
                uid = cur.lastrowid
                if ADMIN_EMAIL and payload["email"].strip().lower() \
                        == ADMIN_EMAIL.strip().lower():
                    conn.execute("UPDATE users SET is_admin=1 WHERE id=?",
                                 (uid,))
                if payload.get("device_id"):
                    conn.execute("INSERT OR IGNORE INTO devices(user_id,device_id)"
                                 " VALUES(?,?)", (uid, payload["device_id"]))
            else:
                uid = payload["user_id"]
                if payload.get("device_id"):
                    conn.execute("INSERT OR IGNORE INTO devices(user_id,device_id)"
                                 " VALUES(?,?)", (uid, payload["device_id"]))
            conn.commit()
            user = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
            conn.close()
            token = make_session(uid)
            return self._json(200, {"token": token, "user": public_user(user)})

        # ---- routes authentifiées ----
        user = self._auth_user()
        if not user:
            return self._json(401, {"error": "Session invalide ou absente."})
        conn = db()
        if path in ("/api/admin/ban", "/api/admin/unban"):
            if not ("is_admin" in user.keys() and user["is_admin"]):
                conn.close()
                return self._json(403, {"error": "Accès réservé à "
                                        "l'administration."})
            target_id = int(data.get("user_id") or 0)
            target = conn.execute("SELECT * FROM users WHERE id=?",
                                  (target_id,)).fetchone()
            if not target:
                conn.close()
                return self._json(404, {"error": "Compte introuvable."})
            if target["is_admin"]:
                conn.close()
                return self._json(400, {"error": "Un compte administrateur "
                                        "ne peut pas être banni."})
            if path == "/api/admin/ban":
                conn.execute("UPDATE users SET banned=1 WHERE id=?",
                             (target_id,))
                # Effet immédiat : sessions fermées et appareils oubliés
                # (à la réactivation, le code de vérification sera
                # redemandé sur chaque appareil).
                conn.execute("DELETE FROM sessions WHERE user_id=?",
                             (target_id,))
                conn.execute("DELETE FROM devices WHERE user_id=?",
                             (target_id,))
                conn.execute("INSERT INTO moderation_events"
                             "(user_id,context,term,ts) VALUES(?,?,?,?)",
                             (user["id"], "admin_ban", target["pseudo"],
                              int(time.time())))
                conn.commit(); conn.close()
                return self._json(200, {"ok": True, "user_id": target_id,
                                        "banned": True})
            conn.execute("UPDATE users SET banned=0 WHERE id=?",
                         (target_id,))
            conn.execute("INSERT INTO moderation_events"
                         "(user_id,context,term,ts) VALUES(?,?,?,?)",
                         (user["id"], "admin_unban", target["pseudo"],
                          int(time.time())))
            conn.commit(); conn.close()
            return self._json(200, {"ok": True, "user_id": target_id,
                                    "banned": False})
        if path in ("/api/admin/approve-registration",
                    "/api/admin/reject-registration"):
            if not ("is_admin" in user.keys() and user["is_admin"]):
                conn.close()
                return self._json(403, {"error": "Accès réservé à "
                                        "l'administration."})
            target_id = int(data.get("user_id") or 0)
            target = conn.execute("SELECT * FROM users WHERE id=?",
                                  (target_id,)).fetchone()
            if not target or target["approved"]:
                conn.close()
                return self._json(404, {"error": "Demande introuvable "
                                        "ou déjà traitée."})
            if target["is_admin"]:
                conn.close()
                return self._json(400, {"error": "Le compte administrateur "
                                        "ne passe pas par cette validation."})
            if path == "/api/admin/approve-registration":
                conn.execute("UPDATE users SET approved=1 WHERE id=?",
                             (target_id,))
                if target["reg_device"]:
                    conn.execute("INSERT OR IGNORE INTO devices"
                                 "(user_id,device_id) VALUES(?,?)",
                                 (target_id, target["reg_device"]))
                contexte = "admin_validation_inscription"
            else:
                conn.execute("DELETE FROM users WHERE id=?", (target_id,))
                contexte = "admin_refus_inscription"
            conn.execute("INSERT INTO moderation_events"
                         "(user_id,context,term,ts) VALUES(?,?,?,?)",
                         (user["id"], contexte, target["pseudo"],
                          int(time.time())))
            conn.commit(); conn.close()
            return self._json(200, {"ok": True, "user_id": target_id})

        if path in ("/api/admin/approve-access",
                    "/api/admin/reject-access"):
            if not ("is_admin" in user.keys() and user["is_admin"]):
                conn.close()
                return self._json(403, {"error": "Accès réservé à "
                                        "l'administration."})
            req_id = int(data.get("request_id") or 0)
            req = conn.execute("SELECT * FROM access_requests WHERE id=?",
                               (req_id,)).fetchone()
            if not req:
                conn.close()
                return self._json(404, {"error": "Demande introuvable "
                                        "ou déjà traitée."})
            cible = conn.execute("SELECT pseudo FROM users WHERE id=?",
                                 (req["user_id"],)).fetchone()
            pseudo = cible["pseudo"] if cible else "?"
            if path == "/api/admin/approve-access":
                conn.execute("INSERT OR IGNORE INTO devices"
                             "(user_id,device_id) VALUES(?,?)",
                             (req["user_id"], req["device_id"]))
                contexte = "admin_validation_connexion"
            else:
                contexte = "admin_refus_connexion"
            conn.execute("DELETE FROM access_requests WHERE id=?",
                         (req_id,))
            conn.execute("INSERT INTO moderation_events"
                         "(user_id,context,term,ts) VALUES(?,?,?,?)",
                         (user["id"], contexte, pseudo, int(time.time())))
            conn.commit(); conn.close()
            return self._json(200, {"ok": True, "request_id": req_id})

        if path in ("/api/admin/terms/add", "/api/admin/terms/remove"):
            if not ("is_admin" in user.keys() and user["is_admin"]):
                conn.close()
                return self._json(403, {"error": "Accès réservé à "
                                        "l'administration."})
            term = (data.get("term") or "").strip().lower()
            norm = _normaliser(term)
            if len(norm) < 2:
                conn.close()
                return self._json(400, {"error": "Terme trop court."})
            if path == "/api/admin/terms/add":
                exists = conn.execute(
                    "SELECT 1 FROM banned_terms WHERE norm=?",
                    (norm,)).fetchone()
                if exists:
                    conn.close()
                    return self._json(400, {"error": "Ce terme est déjà "
                                            "dans la liste interdite."})
                conn.execute("INSERT INTO banned_terms(term,norm,ts)"
                             " VALUES(?,?,?)",
                             (term, norm, int(time.time())))
                contexte = "admin_term_add"
            else:
                cur = conn.execute("DELETE FROM banned_terms WHERE norm=?",
                                   (norm,))
                if cur.rowcount == 0:
                    conn.close()
                    return self._json(404, {"error": "Terme introuvable "
                                            "dans la liste."})
                contexte = "admin_term_remove"
            conn.execute("INSERT INTO moderation_events"
                         "(user_id,context,term,ts) VALUES(?,?,?,?)",
                         (user["id"], contexte, term, int(time.time())))
            conn.commit()
            rows = conn.execute(
                "SELECT term FROM banned_terms ORDER BY term").fetchall()
            conn.close()
            _recharger_termes()
            return self._json(200, {"ok": True,
                                    "terms": [r["term"] for r in rows]})
        if path == "/api/messages":
            to_id = int(data.get("to") or 0)
            text = (data.get("text") or "").strip()
            if not to_id or not text:
                conn.close()
                return self._json(400, {"error": "Destinataire ou message manquant."})
            terme = terme_interdit(text)
            if terme:
                refus_moderation(conn, user["id"], "message", terme)
                conn.close()
                return self._json(422, {"error": "Message refusé par le "
                                        "filtre de modération automatique.",
                                        "moderation": True})
            cur = conn.execute(
                "INSERT INTO messages(from_id,to_id,text,ts) VALUES(?,?,?,?)",
                (user["id"], to_id, text[:1000], int(time.time())))
            conn.commit(); mid = cur.lastrowid; conn.close()
            return self._json(200, {"id": mid})
        if path == "/api/groups":
            name = (data.get("name") or "").strip()
            members = data.get("members") or []
            if len(name) < 2 or len(members) < 1:
                conn.close()
                return self._json(400, {"error": "Nom du groupe ou membres manquants."})
            cur = conn.execute("INSERT INTO groups_tbl(name,owner_id) VALUES(?,?)",
                               (name, user["id"]))
            gid = cur.lastrowid
            conn.execute("INSERT OR IGNORE INTO group_members VALUES(?,?)",
                         (gid, user["id"]))
            for m in members:
                conn.execute("INSERT OR IGNORE INTO group_members VALUES(?,?)",
                             (gid, int(m)))
            conn.commit(); conn.close()
            return self._json(200, {"id": gid, "name": name})
        if path.startswith("/api/groups/") and path.endswith("/messages"):
            gid = int(path.split("/")[3])
            text = (data.get("text") or "").strip()
            member = conn.execute(
                "SELECT 1 FROM group_members WHERE group_id=? AND user_id=?",
                (gid, user["id"])).fetchone()
            if not member:
                conn.close()
                return self._json(403, {"error": "Vous n'êtes pas membre de ce groupe."})
            if not text:
                conn.close()
                return self._json(400, {"error": "Message vide."})
            terme = terme_interdit(text)
            if terme:
                refus_moderation(conn, user["id"], "groupe", terme)
                conn.close()
                return self._json(422, {"error": "Message refusé par le "
                                        "filtre de modération automatique.",
                                        "moderation": True})
            cur = conn.execute(
                "INSERT INTO group_messages(group_id,from_id,text,ts) VALUES(?,?,?,?)",
                (gid, user["id"], text[:1000], int(time.time())))
            conn.commit(); mid = cur.lastrowid; conn.close()
            return self._json(200, {"id": mid})
        if path.startswith("/api/lives/") and path.endswith("/comments"):
            room = urllib.parse.unquote(path.split("/")[3])
            text = (data.get("text") or "").strip()
            if not text:
                conn.close()
                return self._json(400, {"error": "Commentaire vide."})
            terme = terme_interdit(text)
            if terme:
                refus_moderation(conn, user["id"], "live", terme)
                conn.close()
                return self._json(422, {"error": "Commentaire refusé par le "
                                        "filtre de modération automatique.",
                                        "moderation": True})
            cur = conn.execute(
                "INSERT INTO live_comments(room,user_id,pseudo,text,ts) VALUES(?,?,?,?,?)",
                (room, user["id"], user["pseudo"], text[:500], int(time.time())))
            conn.commit(); cid = cur.lastrowid; conn.close()
            return self._json(200, {"id": cid})
        if path == "/api/capture":
            conn.execute("INSERT INTO capture_reports(user_id,type,ts) VALUES(?,?,?)",
                         (user["id"], (data.get("type") or "inconnu")[:120],
                          int(time.time())))
            conn.commit(); conn.close()
            return self._json(200, {"ok": True})
        if path == "/api/report":
            reported = int(data.get("reported") or 0)
            if not reported:
                conn.close()
                return self._json(400, {"error": "Utilisateur à signaler manquant."})
            conn.execute("INSERT INTO reports(reporter_id,reported_id,reason,ts)"
                         " VALUES(?,?,?,?)",
                         (user["id"], reported, (data.get("reason") or "")[:500],
                          int(time.time())))
            conn.commit(); conn.close()
            return self._json(200, {"ok": True})
        if path == "/api/block":
            blocked = int(data.get("blocked") or 0)
            if not blocked:
                conn.close()
                return self._json(400, {"error": "Utilisateur à bloquer manquant."})
            conn.execute("INSERT OR IGNORE INTO blocks VALUES(?,?)",
                         (user["id"], blocked))
            conn.commit(); conn.close()
            return self._json(200, {"ok": True})
        if path == "/api/stories":
            text = (data.get("text") or "").strip()
            music = (data.get("music") or "").strip()
            if not text:
                conn.close()
                return self._json(400, {"error": "Story vide."})
            terme = terme_interdit(text)
            if terme:
                refus_moderation(conn, user["id"], "story", terme)
                conn.close()
                return self._json(422, {"error": "Story refusée par le "
                                        "filtre de modération automatique.",
                                        "moderation": True})
            cur = conn.execute(
                "INSERT INTO stories(user_id,text,music,ts) VALUES(?,?,?,?)",
                (user["id"], text[:300], music[:200], int(time.time())))
            conn.commit(); sid = cur.lastrowid; conn.close()
            return self._json(200, {"id": sid})
        if path == "/api/ghost":
            target = int(data.get("target_id") or 0)
            if not target:
                conn.close()
                return self._json(400, {"error": "Contact manquant."})
            if data.get("on"):
                conn.execute("INSERT OR IGNORE INTO ghost_pairs VALUES(?,?)",
                             (user["id"], target))
            else:
                conn.execute("DELETE FROM ghost_pairs WHERE user_id=?"
                             " AND target_id=?", (user["id"], target))
            conn.commit(); conn.close()
            return self._json(200, {"ok": True})
        if path == "/api/calls/signal":
            to_id = int(data.get("to") or 0)
            kind = data.get("kind") or ""
            if not to_id or kind not in ("offer", "answer", "ice", "hangup"):
                conn.close()
                return self._json(400, {"error": "Signal d'appel invalide."})
            conn.execute("INSERT INTO signals(from_id,to_id,kind,data,ts) VALUES(?,?,?,?,?)",
                         (user["id"], to_id, kind,
                          json.dumps(data.get("data") or {}), int(time.time())))
            conn.commit(); conn.close()
            return self._json(200, {"ok": True})
        conn.close()
        return self._json(404, {"error": "Route inconnue."})

    def do_DELETE(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/account":
            user = self._auth_user()
            if not user:
                return self._json(401, {"error": "Session invalide ou absente."})
            uid = user["id"]
            conn = db()
            for tbl, col in [("devices", "user_id"), ("sessions", "user_id"),
                             ("messages", "from_id"), ("messages", "to_id"),
                             ("group_messages", "from_id"),
                             ("live_comments", "user_id"),
                             ("capture_reports", "user_id"),
                             ("reports", "reporter_id"), ("reports", "reported_id"),
                             ("blocks", "user_id"), ("blocks", "blocked_id"),
                             ("signals", "from_id"), ("signals", "to_id"),
                             ("group_members", "user_id"),
                             ("stories", "user_id"),
                             ("ghost_pairs", "user_id"),
                             ("ghost_pairs", "target_id"),
                             ("moderation_events", "user_id")]:
                conn.execute("DELETE FROM %s WHERE %s=?" % (tbl, col), (uid,))
            conn.execute("DELETE FROM groups_tbl WHERE owner_id=?", (uid,))
            conn.execute("DELETE FROM users WHERE id=?", (uid,))
            conn.commit(); conn.close()
            return self._json(200, {"ok": True, "deleted": True})
        return self._json(404, {"error": "Route inconnue."})

def main():
    init_db()
    amorcer_comptes()
    _recharger_termes()
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    real = bool(os.environ.get("SMTP_HOST") or os.environ.get("TWILIO_ACCOUNT_SID"))
    print("MSN server v2.7.1 — http://%s:%d  (base : %s)" % (HOST, PORT, DB_PATH), flush=True)
    print("Envoi des codes : %s" % ("RÉEL (SMTP/Twilio configuré)"
          if real else "aucun canal — validation manuelle par la créatrice, aucun mode démo"), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
