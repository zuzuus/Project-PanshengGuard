"""
FastAPI backend for the Phishing Email Sophistication Scorer.

Replaces from streamlit to Laravel frontend, with a REST API.

"""

import re
import html
import json
import base64
import binascii
import time
import pickle
import logging
import threading
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from scipy.sparse import hstack
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from defence import normalise
from features import FEATURE_ORDER, extract_features, extract_links, find_sender, host_of
from preprocess import preprocess
from score import score_label, sophistication_score, generate_tips
from virustotal import MAX_URLS, extract_urls, scan_urls, lookup_files, is_configured as virustotal_configured
import eml as eml_reader

# -------------------------------------------------
# CONFIG
# -------------------------------------------------

MAX_INPUT_LENGTH = 50_000       # characters
MAX_REQUESTS     = 5            # per window, per client
WINDOW_SECONDS   = 60

# Every file this service reads or writes sits next to this one, so it starts
# the same way whichever folder uvicorn is launched from. Relative names
# resolved against the working directory instead: started from anywhere else
# the model files were "not found" and the threshold quietly fell back to 0.5.
BASE = Path(__file__).resolve().parent

# Decision threshold for calling an email phishing. Written by train.py so it
# always matches the model that was trained alongside it; 0.5 if that file is
# missing. Lowering it catches more phishing at the cost of more false alarms.
def _load_threshold(default: float = 0.5) -> float:
    try:
        with open(BASE / "threshold.json", encoding="utf-8") as f:
            return float(json.load(f)["threshold"])
    except (OSError, ValueError, KeyError, TypeError):
        return default


THRESHOLD = _load_threshold()

# Lock this down to your actual frontend origin(s) before deploying.
# "*" is fine for local dev only.
ALLOWED_ORIGINS = [
    "http://localhost:8001",
    "http://127.0.0.1:8001",
    # "https://your-laravel-domain.com",
]

# Plain-English wording for each binary feature, so the interface can tell the
# user WHY a mail scored the way it did instead of showing a bare risk badge.
SIGNAL_TEXT = {
    "link_has_ip":          "The link points at a raw IP address instead of a domain name.",
    "link_is_shortener":    "The link uses a URL shortener, which hides the real destination.",
    "link_suspicious_tld":  "The link uses a domain ending commonly registered for scams.",
    "link_brand_typosquat": "The link domain is a near-miss spelling of a well-known brand.",
    "sender_link_mismatch": "The sender's domain does not match the domain being linked to.",
    "has_urgency":          "The message pressures you to act within a short deadline.",
    "has_threat":           "The message threatens suspension, loss of access or legal action.",
    "asks_credentials":     "The message asks you to enter a password, TAC, PIN or card details.",
    "has_reward_money":     "The message offers money, a prize, a refund or a voucher.",
    "generic_greeting":     "The message opens with a generic greeting rather than your name.",
}

TRUSTED_DOMAINS = [
    # --- Malaysian banks ---
    "maybank2u.com.my",
    "maybank.com.my",
    "cimbclicks.com.my",
    "cimb.com.my",
    "pbebank.com",
    "publicbank.com.my",
    "rhbgroup.com",
    "hongleongconnect.my",
    "hlb.com.my",
    "bankislam.com",
    "ambank.com.my",
    "amonline.com.my",
    "bsn.com.my",
    "alliancebank.com.my",
    "affinalways.com",
    "muamalat.com.my",
    "agrobank.com.my",
    "ocbc.com.my",
    "hsbc.com.my",
    "uob.com.my",

    # --- Government / statutory bodies ---
    "kwsp.gov.my",
    "hasil.gov.my",
    "jpj.gov.my",
    "jpn.gov.my",
    "imi.gov.my",
    "pdrm.gov.my",
    "rmp.gov.my",
    "perkeso.gov.my",
    "malaysia.gov.my",
    "mycert.org.my",
    "mampu.gov.my",

    # --- E-wallets / payments ---
    "touchngo.com.my",
    "tngdigital.com.my",
    "boost.com.my",
    "setel.com.my",
    "bigpay.com.my",
    "grab.com",

    # --- E-commerce ---
    "shopee.com.my",
    "lazada.com.my",
    "zalora.com.my",
    "pgmall.my",
    "mudah.my",

    # --- Telcos ---
    "maxis.com.my",
    "celcom.com.my",
    "digi.com.my",
    "celcomdigi.com",
    "umobile.com.my",
    "unifi.com.my",
    "tm.com.my",
    "yes.my",

    # --- Utilities ---
    "tnb.com.my",
    "airselangor.com",
    "syabas.com.my",
    "gasmalaysia.com",

    # --- Logistics / courier ---
    "pos.com.my",
    "jtexpress.my",
    "ninjavan.co",
    "gdexpress.com",
    "citylinkexpress.com",
    "dhl.com",

    # --- Subscription / media ---
    "astro.com.my",
    "netflix.com",
    "spotify.com",

    # --- Social media / messaging ---
    "facebook.com",
    "fb.com",
    "messenger.com",
    "instagram.com",
    "threads.net",
    "twitter.com",
    "tiktok.com",
    "youtube.com",
    "linkedin.com",
    "whatsapp.com",
    "telegram.org",
    "snapchat.com",
    "pinterest.com",
    "reddit.com",
    "discord.com",
    "twitch.tv",
    "wechat.com",

    # --- Education: public universities (IPTA) ---
    "gmi.edu.my",
    "um.edu.my",
    "ukm.edu.my",
    "upm.edu.my",
    "usm.my",
    "utm.my",
    "uitm.edu.my",
    "uum.edu.my",
    "iium.edu.my",
    "uiam.edu.my",
    "unimas.my",
    "ums.edu.my",
    "upsi.edu.my",
    "usim.edu.my",
    "umt.edu.my",
    "umpsa.edu.my",
    "unimap.edu.my",
    "uthm.edu.my",
    "utem.edu.my",
    "umk.edu.my",
    "unisza.edu.my",
    "upnm.edu.my",

    # --- Education: private universities ---
    "uniten.edu.my",
    "utp.edu.my",
    "mmu.edu.my",
    "utar.edu.my",
    "tarc.edu.my",
    "unikl.edu.my",
    "taylors.edu.my",
    "sunway.edu.my",
    "monash.edu.my",
    "nottingham.edu.my",
    "curtin.edu.my",
    "swinburne.edu.my",
    "inti.edu.my",
    "segi.edu.my",
    "ucsiuniversity.edu.my",
    "help.edu.my",
    "apu.edu.my",
    "apiit.edu.my",
    "msu.edu.my",
    "mahsa.edu.my",
    "imu.edu.my",
    "iukl.edu.my",
    "cyberjaya.edu.my",
    "nilai.edu.my",
    "lincoln.edu.my",
    "firstcity.edu.my",
    "oum.edu.my",
    "wou.edu.my",
    "aeu.edu.my",
    "unitar.my",

    # --- Education: ministries / agencies ---
    "moe.gov.my",
    "mohe.gov.my",
    "mqa.gov.my",
    "ptptn.gov.my",
    "jpa.gov.my",
    "mara.gov.my",
    "politeknik.edu.my",
    "mypolycc.edu.my",

    # --- Education: learning platforms & academic tools ---
    "moodle.org",
    "blackboard.com",
    "instructure.com",
    "turnitin.com",
    "coursera.org",
    "edx.org",
    "udemy.com",
    "khanacademy.org",
    "zoom.us",
    "office.com",
    "overleaf.com",
    "mendeley.com",
    "researchgate.net",
    "sciencedirect.com",
    "springer.com",
    "scopus.com",
    "ieee.org",
    "grammarly.com",

    # --- Global ---
    "google.com",
    "microsoft.com",
    "apple.com",
    "github.com",
    "amazon.com",
]

# -------------------------------------------------
# AUDIT LOGGING (unchanged behaviour from app.py)
# -------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
_audit = logging.getLogger("phishing_detector")

# -------------------------------------------------
# RATE LIMITING
# -------------------------------------------------
# Streamlit used st.session_state, which only exists inside a single browser
# tab's Streamlit session. There is no equivalent in a stateless API.
#
# Keying off request.client.host looks like the obvious replacement, but it is
# wrong here: the browser never talks to this service. Laravel calls it
# server-side, so every request in the whole application arrives from the same
# address, and the limit would apply to the application as a whole - five
# analyses per minute shared between every user at once. Two people opening the
# site together would trip it, and so would the browser extension, which scans
# once per email.
#
# Laravel names the account (or guest session) it is acting for in X-Client-Id,
# and that is what gets limited.

_request_log: dict[str, deque] = defaultdict(deque)

# analyze() is a plain def, so FastAPI runs it on a thread pool. Without a lock,
# the eviction sweep can iterate the dict while another request is adding a
# client to it, which raises "dictionary changed size during iteration".
_request_lock = threading.Lock()

# Above this many tracked clients, sweep the idle ones on each admission.
_EVICT_THRESHOLD = 512


def client_key(request: Request) -> str:
    """
    Identify who to rate limit.

    X-Client-Id is trusted, which is only acceptable because this service is
    not publicly reachable - it listens on localhost and only the Laravel app
    calls it. If it is ever exposed on a public address, drop this header and
    enforce the limit at the reverse proxy instead, where a caller cannot
    choose its own identity.
    """
    forwarded = request.headers.get("x-client-id", "").strip()
    if forwarded:
        return forwarded[:128]
    if request.client:
        return request.client.host
    return "unknown"


def _evict_idle(now: float) -> None:
    """
    Forget clients that have gone quiet.

    Without this the dict gains one permanent entry per distinct client and
    never shrinks for the lifetime of the process.
    """
    if len(_request_log) < _EVICT_THRESHOLD:
        return
    stale = [k for k, q in _request_log.items() if not q or now - q[-1] > WINDOW_SECONDS]
    for key in stale:
        del _request_log[key]


def check_rate_limit(client_id: str) -> bool:
    with _request_lock:
        now = time.time()
        q = _request_log[client_id]
        while q and now - q[0] > WINDOW_SECONDS:
            q.popleft()
        if len(q) >= MAX_REQUESTS:
            return False
        q.append(now)
        _evict_idle(now)
        return True


# -------------------------------------------------
# SECURITY HELPERS (identical to app.py)
# -------------------------------------------------

# Lines a webmail interface adds around the message when someone selects the
# page and copies it. They are not part of the email, but they do change what
# the model sees: a real Maybank alert copied out of Gmail arrived carrying
# "Skip to content", a message counter and three stacked notifications, which
# tripled its length and flipped the verdict.
_CHROME_PATTERNS = [
    r'^\s*skip to content\s*$',
    r'^\s*using \w[\w .]* with screen readers\s*$',
    r'^\s*\d+\s+of\s+[\d,]+\s*$',
    r'^\s*(inbox|sent|drafts|spam|starred|archive|important)\s*$',
    r'^\s*to me\s*$',
    r'^\s*none selected\s*$',
    r'^\s*unsubscribe\s*$',
    # "Thu, Sep 3, 9:53 AM (12 days ago)" and similar mailbox timestamps
    r'^\s*\w{3},\s+\w{3}\s+\d{1,2},?\s+\d{1,2}:\d{2}\s*(AM|PM)?\s*(\([^)]*\))?\s*$',
    r'^\s*\w{3}\s+\d{1,2},\s+\d{4},\s+\d{1,2}:\d{2}\s*(AM|PM)\s*(\([^)]*\))?\s*$',
]
_CHROME_RE = [re.compile(p, re.IGNORECASE) for p in _CHROME_PATTERNS]


def strip_mail_client_chrome(text: str) -> str:
    """Drop webmail interface lines so only the message itself is analysed."""
    kept = [ln for ln in str(text).split("\n")
            if not any(rx.match(ln) for rx in _CHROME_RE)]
    return "\n".join(kept).strip()


def sanitize_input(text: str) -> str:
    text = re.sub(r'<script[^>]*>.*?</script>', '', text, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r'<[^>]+>', '', text)
    text = html.unescape(text)
    return text


def mask_pii(text: str) -> str:
    text = re.sub(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b', '[EMAIL]', text)
    text = re.sub(r'\b(\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b', '[PHONE]', text)
    text = re.sub(r'\b(?:\d{4}[-\s]?){3}\d{4}\b', '[CARD]', text)
    return text


def _is_trusted_host(host: str) -> bool:
    return any(host == domain or host.endswith("." + domain)
               for domain in TRUSTED_DOMAINS)


def trust_score(text: str) -> float | None:
    """
    0.9 if every link in the mail points at a domain we recognise, 0.3 if any
    link does not, None when the mail has no links to judge.

    Matching is on the parsed host, not a substring of the raw text. A plain
    "domain in text" test is trivially bypassed: "login-facebook.com" contains
    "facebook.com", and "secure-maybank2u.com.my.attacker.net" contains
    "maybank2u.com.my", so both would have been scored as trusted. Only an exact
    host match or a real subdomain of one counts.

    Only real links count, and all of them have to pass. Domains mentioned bare
    in prose used to count too, and one trusted host anywhere was enough - so
    "log in at maybank2u.com.my" followed by a link to mbb-verify.xyz was
    reported as pointing at a known-good domain.
    """
    hosts = [host_of(link) for link in extract_links(text)]
    if not hosts:
        return None
    return 0.9 if all(_is_trusted_host(h) for h in hosts) else 0.3


# -------------------------------------------------
# MODEL LOADING (once, at startup — replaces st.cache_resource)
# -------------------------------------------------

MODEL = None
VECTORIZER = None
SCALER = None


def load_model():
    """
    Load the three artefacts train.py writes. They are a matched set - the
    scaler was fitted on the same rows as the model, so mixing an old scaler
    with a new model silently shifts every numeric feature.
    """
    global MODEL, VECTORIZER, SCALER
    missing = [n for n in ("model.pkl", "vectorizer.pkl", "scaler.pkl")
               if not (BASE / n).exists()]
    if missing:
        raise RuntimeError(f"{', '.join(missing)} not found in {BASE}. Run train.py first.")
    with open(BASE / "model.pkl", "rb") as f:
        MODEL = pickle.load(f)
    with open(BASE / "vectorizer.pkl", "rb") as f:
        VECTORIZER = pickle.load(f)
    with open(BASE / "scaler.pkl", "rb") as f:
        SCALER = pickle.load(f)

    # Fail at startup with a readable message rather than 500-ing on the first
    # request from somewhere deep inside sklearn.
    #
    # uvicorn --reload watches .py files but not .pkl files, so retraining
    # swaps the artefacts on disk without restarting the server. Whichever way
    # the mismatch happens, the fix is the same: retrain, then restart.
    n_feat = getattr(SCALER, "n_features_in_", None)
    n_text = len(getattr(VECTORIZER, "vocabulary_", {}))
    n_model = getattr(MODEL, "n_features_in_", None)

    if n_feat != len(FEATURE_ORDER):
        raise RuntimeError(
            f"scaler.pkl expects {n_feat} features but features.py defines "
            f"{len(FEATURE_ORDER)}. The saved artefacts are older than the code "
            f"- run 'python train.py', then restart this server."
        )
    if n_model != n_text + n_feat:
        raise RuntimeError(
            f"model.pkl expects {n_model} inputs but vectorizer + scaler supply "
            f"{n_text} + {n_feat} = {n_text + n_feat}. The three .pkl files are "
            f"not from the same training run - run 'python train.py', then "
            f"restart this server."
        )
    _audit.info("model_loaded | tfidf=%d | features=%d | total=%d",
                n_text, n_feat, n_model)


# -------------------------------------------------
# APP
# -------------------------------------------------

@asynccontextmanager
async def lifespan(_app: FastAPI):
    load_model()
    yield


app = FastAPI(title="Phishing Email Sophistication API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["POST", "GET"],
    allow_headers=["*"],
)


# -------------------------------------------------
# SCHEMAS
# -------------------------------------------------

class AnalyzeRequest(BaseModel):
    email_text: str = Field(..., description="Raw pasted email subject + body")
    check_urls: bool = Field(True, description="Whether to run VirusTotal URL scan")
    sender: str | None = Field(None, max_length=320,
                               description="Sender's address, if the caller knows it")


class UrlResult(BaseModel):
    url: str
    status: str
    malicious: int
    suspicious: int
    total: int


class Tip(BaseModel):
    technique: str
    warning: str
    advice: str


class LinkInfo(BaseModel):
    host: str       # the link's host only: no path, query or credentials
    trusted: bool   # a known-good domain or one of its subdomains


MAX_LINK_HOSTS = 10


def link_hosts(text: str) -> list[dict]:
    """
    Each distinct host the mail links to, in order, with whether it is trusted.

    Only the host leaves this service. The path and query can carry a one-time
    token (a password reset, a magic login), and the website stores this list.
    """
    hosts = dict.fromkeys(h for h in (host_of(link) for link in extract_links(text)) if h)
    return [{"host": h, "trusted": _is_trusted_host(h)} for h in list(hosts)[:MAX_LINK_HOSTS]]


class AnalyzeResponse(BaseModel):
    label: str
    is_phishing: bool
    probability: float
    sophistication_score: float
    risk: str
    techniques: dict[str, list[str]]
    url_results: list[UrlResult]
    clean_tokens: str
    tips: list[Tip]
    checklist: list[str]
    link_trusted: bool | None   # do all the links go to known-good domains? None: no links
    trust_score: float | None   # 0.9 if yes, 0.3 if not (reported, not a model input)
    signals: list[str]          # human-readable red flags that fired on this mail
    links: list[LinkInfo]       # hosts the mail links to, checked with VirusTotal or not


# -------------------------------------------------
# ENDPOINTS
# -------------------------------------------------

def _training_info() -> dict:
    """What train.py recorded next to the model it saved (threshold.json)."""
    try:
        with open(BASE / "threshold.json", encoding="utf-8") as f:
            info = json.load(f)
    except (OSError, ValueError):
        return {}
    return info if isinstance(info, dict) else {}


@app.get("/api/health")
def health():
    # The website's admin page reads this. Nothing in it is secret: it says
    # whether a VirusTotal key is set, never the key itself.
    try:
        trained_at = datetime.fromtimestamp(
            (BASE / "model.pkl").stat().st_mtime, timezone.utc
        ).isoformat(timespec="seconds")
    except OSError:
        trained_at = None

    n_features = getattr(MODEL, "n_features_in_", None)

    return {
        "status": "ok",
        "model_loaded": MODEL is not None,
        "model": type(MODEL).__name__ if MODEL is not None else None,
        "features": int(n_features) if n_features is not None else None,
        "threshold": THRESHOLD,
        "dataset": _training_info().get("dataset"),
        "trained_at": trained_at,
        "virustotal_configured": virustotal_configured(),
    }


@app.post("/api/analyze", response_model=AnalyzeResponse)
def analyze(payload: AnalyzeRequest, request: Request):
    return _run_analysis(payload.email_text, payload.check_urls, payload.sender, client_key(request))


class AnalyzeEmlRequest(BaseModel):
    eml_base64: str = Field(..., description="The whole .eml file, base64-encoded")
    check_urls: bool = Field(True, description="Check links and attachment hashes with VirusTotal")


class AnalyzeEmlResponse(AnalyzeResponse):
    analysed_text: str   # subject and readable body, as the model read them
    eml: dict            # sender checks, attachments and pictures: see eml.py


@app.post("/api/analyze-eml", response_model=AnalyzeEmlResponse)
def analyze_eml(payload: AnalyzeEmlRequest, request: Request):
    """
    Analyse a whole email file: the same text analysis as /api/analyze, plus
    the sender checks, attachments and pictures that only the file carries.
    """
    try:
        raw = base64.b64decode(payload.eml_base64, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(status_code=400, detail="The email file could not be read.")
    if len(raw) > eml_reader.MAX_EML_BYTES:
        raise HTTPException(status_code=413, detail="The email file is larger than 10 MB.")

    try:
        parsed = eml_reader.parse(raw)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except Exception:  # a malformed message must not surface as a traceback
        _audit.exception("eml_unreadable | bytes=%d", len(raw))
        raise HTTPException(status_code=422, detail="This email file could not be read.")

    # Links the reader never sees as text (behind HTML links, inside QR
    # codes) go on the end, so the link checks and VirusTotal see them too.
    text = parsed["text"]
    if parsed["extra_urls"]:
        text = f"{text}\n\n" + "\n".join(parsed["extra_urls"])
    if not text.strip():
        raise HTTPException(status_code=422, detail="The email has no text, pictures or attachments to analyse.")

    result = _run_analysis(text[:MAX_INPUT_LENGTH], payload.check_urls, parsed["sender"],
                           client_key(request), priority_urls=parsed["priority_urls"])

    report = parsed["report"]
    if payload.check_urls:
        # Riskiest attachments first; pictures last. Hashes only, never the files.
        ranked = sorted(report["attachments"], key=lambda a: (
            a["is_image"], -sum(f["severity"] == "high" for f in a["flags"])))
        verdicts = lookup_files([a["sha256"] for a in ranked if not a["is_image"]])
        for attachment in report["attachments"]:
            attachment["virustotal"] = verdicts.get(attachment["sha256"])
            if (attachment["virustotal"] or {}).get("status") in ("malicious", "suspicious"):
                report["findings"].append({
                    "code": "attachment_flagged",
                    "text": f"VirusTotal engines flag the attachment {attachment['filename']} as {attachment['virustotal']['status']}.",
                    "severity": "high",
                })

    _audit.info("eml | bytes=%d | attachments=%d | qr=%d | findings=%s",
                len(raw), len(report["attachments"]), len(report["qr_codes"]),
                [f["code"] for f in report["findings"]])

    return AnalyzeEmlResponse(**result.model_dump(), analysed_text=parsed["text"], eml=report)


def _run_analysis(email_input, check_urls: bool, sender_hint: str | None, client_id: str,
                  priority_urls: list[str] | None = None) -> AnalyzeResponse:
    """The analysis behind both endpoints: one email's text in, a verdict out."""
    # --- Input validation (#3) ---
    if not isinstance(email_input, str) or not email_input.strip():
        raise HTTPException(status_code=400, detail="Email text cannot be empty.")

    if len(email_input) > MAX_INPUT_LENGTH:
        _audit.warning("input_rejected | reason=too_long | len=%d", len(email_input))
        raise HTTPException(
            status_code=413,
            detail=f"Input too long. Maximum {MAX_INPUT_LENGTH:,} characters allowed.",
        )

    # --- Rate limiting (#6) ---
    if not check_rate_limit(client_id):
        _audit.warning("rate_limit_exceeded | client=%s", client_id)
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit reached: max {MAX_REQUESTS} analyses per {WINDOW_SECONDS}s.",
        )

    # --- Undo character-level obfuscation before anything reads the text ---
    #
    # Measured on the 539 phishing emails in the dataset: an attacker who swaps
    # Latin letters for identical-looking Cyrillic ones, or writes "v3r1fy",
    # drops detection to 95.9-97.8%. Combined with a clean-looking link it falls
    # to 46.2%. Folding those characters back first restores the text attacks
    # to 98.7-100% and lifts the combined case to 78.7%.
    #
    # It costs nothing: false alarms on the 503 legitimate emails were 0.0%
    # both with and without this step. See experiment.py.
    email_input = normalise(email_input)

    # --- Strip webmail chrome, then sanitize + mask PII (#8, #4, #7) ---
    # The chrome has to go before anything measures the text, otherwise the
    # interface lines count towards body_length and all-caps totals.
    mail_text = strip_mail_client_chrome(email_input)
    safe_input = sanitize_input(mail_text)
    safe_input = mask_pii(safe_input)

    clean_text = preprocess(safe_input)
    if not clean_text.strip():
        raise HTTPException(status_code=422, detail="No usable text after preprocessing.")

    # --- Build the feature vector, exactly as train.py does ---
    #
    #     hstack([ TF-IDF(clean_text) , scaled features.py block ])
    #
    # The numeric block comes from features.py, which train.py also imports, so
    # the ordering cannot drift. Note the features are read from the RAW input,
    # not the sanitised text: stripping HTML and masking PII would destroy the
    # link structure the features exist to measure.
    #
    # trust_score is deliberately NOT among them. In the training data every
    # legitimate email links to a known-good domain and every phishing email
    # does not, so as an input it separates the classes perfectly and the
    # classifier stops learning anything else (measured on the earlier model: it
    # carried ~14x the weight of the strongest word). It is reported as its own
    # signal instead, and VirusTotal handles domain reputation properly below.
    vec_text = VECTORIZER.transform([clean_text])
    # The sender only feeds sender_link_mismatch, which is reported in
    # `signals` below but is not a model input (see features.py), so knowing
    # it never moves the verdict. The extension reads it from Gmail; for
    # pasted text it comes from a "From:" line, when there is one.
    sender = (sender_hint or "").strip() or find_sender(mail_text)
    feats = extract_features(mail_text, sender)
    vec_feats = SCALER.transform(np.array([[feats[k] for k in FEATURE_ORDER]]))
    vec = hstack([vec_text, vec_feats]).tocsr()

    # mail_text rather than safe_input: sanitising strips HTML, and with it the
    # href of every <a> tag, which is exactly where a disguised link lives.
    score_trust = trust_score(mail_text)

    # --- Predict ---
    if hasattr(MODEL, "predict_proba"):
        prob = float(MODEL.predict_proba(vec)[0][1])
    else:
        prob = float(MODEL.predict(vec)[0])

    label = "PHISHING" if prob >= THRESHOLD else "LEGITIMATE"
    is_phish = label == "PHISHING"

    # --- Sophistication score ---
    score, found, _explanation = sophistication_score(safe_input, prob)
    risk = score_label(score)

    # --- Plain-language tips ---
    tips_data = generate_tips(found, is_phish)

    _audit.info(
        "analysis | input_len=%d | label=%s | prob=%.3f | score=%s | risk=%s",
        len(email_input), label, prob, score, risk,
    )

    # --- URL scan (VirusTotal) ---
    url_results: list[dict] = []
    if check_urls:
        urls = list(dict.fromkeys(list(priority_urls or []) + extract_urls(email_input)))[:MAX_URLS]
        if urls:
            url_results = scan_urls(urls)
            _audit.info("url_scan | count=%d | urls=%s", len(url_results), [r["url"] for r in url_results])

    return AnalyzeResponse(
        label=label,
        is_phishing=is_phish,
        probability=prob,
        sophistication_score=score,
        risk=risk,
        techniques=found,
        url_results=url_results,
        clean_tokens=clean_text,
        tips=tips_data["tips"],
        checklist=tips_data["checklist"],
        link_trusted=None if score_trust is None else score_trust >= 0.9,
        trust_score=score_trust,
        signals=[SIGNAL_TEXT[k] for k in SIGNAL_TEXT if feats.get(k, 0.0) >= 1.0],
        # mail_text for the same reason as trust_score: the href of an <a> tag.
        links=link_hosts(mail_text),
    )
