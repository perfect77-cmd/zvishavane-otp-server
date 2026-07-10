import base64
import hmac
import os
import re
import smtplib
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from email.message import EmailMessage
from email.utils import formataddr
from threading import Lock

from flask import Flask, jsonify, request


APP_NAME = os.environ.get("APP_NAME", "Zvishavane Accommodation")
OFFICIAL_OTP_EMAIL = os.environ.get("OFFICIAL_OTP_EMAIL", "r2010589c@students.msu.ac.zw")
OFFICIAL_OTP_WHATSAPP = os.environ.get("OFFICIAL_OTP_WHATSAPP", "+263717005382")

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_RE = re.compile(r"^\+?[0-9]{7,15}$")
CODE_RE = re.compile(r"^\d{4,8}$")

RATE_LIMIT_IP_PER_MINUTE = int(os.environ.get("RATE_LIMIT_IP_PER_MINUTE", "30"))
RATE_LIMIT_RECIPIENT_PER_HOUR = int(os.environ.get("RATE_LIMIT_RECIPIENT_PER_HOUR", "5"))

app = Flask(__name__)
rate_buckets = defaultdict(deque)
rate_lock = Lock()


class ConfigError(Exception):
    pass


def json_error(message, status):
    return jsonify({"ok": False, "error": message}), status


def client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",", 1)[0].strip()
    return request.remote_addr or "unknown"


def check_bearer_token():
    expected = os.environ.get("OTP_SHARED_TOKEN", "").strip()
    if not expected:
        return None
    auth_header = request.headers.get("Authorization", "")
    prefix = "Bearer "
    if not auth_header.startswith(prefix):
        return json_error("Missing bearer token.", 401)
    supplied = auth_header[len(prefix):].strip()
    if not hmac.compare_digest(supplied, expected):
        return json_error("Invalid bearer token.", 403)
    return None


def too_many_requests(key, limit, window_seconds):
    now = time.time()
    with rate_lock:
        bucket = rate_buckets[key]
        while bucket and bucket[0] <= now - window_seconds:
            bucket.popleft()
        if len(bucket) >= limit:
            return True
        bucket.append(now)
    return False


def check_rate_limits(channel, recipient):
    ip_key = "ip:" + client_ip()
    recipient_key = channel + ":" + recipient
    if too_many_requests(ip_key, RATE_LIMIT_IP_PER_MINUTE, 60):
        return json_error("Too many OTP requests from this network. Try again shortly.", 429)
    if too_many_requests(recipient_key, RATE_LIMIT_RECIPIENT_PER_HOUR, 60 * 60):
        return json_error("Too many OTP requests for this account. Try again later.", 429)
    return None


def allowed_email_domain(email):
    allowed = os.environ.get("OTP_ALLOWED_EMAIL_DOMAINS", "").strip()
    if not allowed:
        return True
    domain = email.rsplit("@", 1)[-1].lower()
    domains = [item.strip().lower() for item in allowed.split(",") if item.strip()]
    return domain in domains


def clean_email(value):
    email = str(value or "").strip().lower()
    if not EMAIL_RE.match(email):
        raise ValueError("Enter a valid email address.")
    if not allowed_email_domain(email):
        raise ValueError("This email domain is not allowed.")
    return email


def clean_phone(value):
    raw = str(value or "").replace(" ", "").replace("-", "").strip()
    digits = "".join(ch for ch in raw if ch.isdigit())
    if digits.startswith("00263"):
        digits = "263" + digits[5:]
    elif digits.startswith("0") and len(digits) == 10:
        digits = "263" + digits[1:]
    elif len(digits) == 9 and digits.startswith("7"):
        digits = "263" + digits
    phone = "+" + digits if digits.startswith("263") else raw
    if not PHONE_RE.match(phone):
        raise ValueError("Enter a valid phone number in international format.")
    return phone


def clean_code(value):
    code = str(value or "").strip()
    if not CODE_RE.match(code):
        raise ValueError("OTP code must be 4 to 8 digits.")
    return code


def otp_body(code):
    return (
        "Your " + APP_NAME + " reset code is " + code + ".\n\n"
        "It expires in 10 minutes. If you did not request this code, ignore this message."
    )


def smtp_port():
    return int(os.environ.get("SMTP_PORT", "587"))


def send_email(to_email, code):
    host = os.environ.get("SMTP_HOST", "").strip()
    username = os.environ.get("SMTP_USERNAME", "").strip()
    password = os.environ.get("SMTP_PASSWORD", "").strip()
    from_email = os.environ.get("OTP_FROM_EMAIL", OFFICIAL_OTP_EMAIL or username).strip()
    from_name = os.environ.get("OTP_FROM_NAME", APP_NAME).strip()
    if not host or not from_email:
        raise ConfigError("Email is not configured. Set SMTP_HOST and OTP_FROM_EMAIL on the server.")
    if username and not password:
        raise ConfigError("SMTP_USERNAME is set but SMTP_PASSWORD is missing on the server.")

    message = EmailMessage()
    message["From"] = formataddr((from_name, from_email))
    message["To"] = to_email
    message["Subject"] = APP_NAME + " password reset"
    message.set_content(otp_body(code))

    port = smtp_port()
    timeout = int(os.environ.get("SMTP_TIMEOUT_SECONDS", "20"))
    use_ssl = os.environ.get("SMTP_USE_SSL", "0").strip() == "1" or port == 465
    use_starttls = os.environ.get("SMTP_STARTTLS", "1").strip() != "0"
    context = ssl.create_default_context()

    if use_ssl:
        with smtplib.SMTP_SSL(host, port, context=context, timeout=timeout) as server:
            if username:
                server.login(username, password)
            server.send_message(message)
        return

    with smtplib.SMTP(host, port, timeout=timeout) as server:
        if use_starttls:
            server.starttls(context=context)
        if username:
            server.login(username, password)
        server.send_message(message)


def send_whatsapp_with_webhook(to_phone, code):
    webhook_url = os.environ.get("WHATSAPP_WEBHOOK_URL", "").strip()
    if not webhook_url:
        return False
    payload = urllib.parse.urlencode({
        "to": to_phone,
        "from": OFFICIAL_OTP_WHATSAPP,
        "body": otp_body(code),
        "code": code,
    }).encode("utf-8")
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    token = os.environ.get("WHATSAPP_WEBHOOK_TOKEN", "").strip()
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(webhook_url, data=payload, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=20) as response:
        if not 200 <= response.status < 300:
            raise RuntimeError("WhatsApp webhook returned status " + str(response.status))
    return True


def send_whatsapp_with_twilio(to_phone, code):
    account_sid = os.environ.get("TWILIO_ACCOUNT_SID", "").strip()
    auth_token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    from_number = os.environ.get("TWILIO_WHATSAPP_FROM", "").strip()
    if not account_sid or not auth_token or not from_number:
        raise ConfigError("WhatsApp is not configured. Set WHATSAPP_WEBHOOK_URL or Twilio WhatsApp credentials on the server.")

    payload = urllib.parse.urlencode({
        "To": "whatsapp:" + to_phone,
        "From": from_number,
        "Body": otp_body(code),
    }).encode("utf-8")
    auth = base64.b64encode((account_sid + ":" + auth_token).encode("utf-8")).decode("ascii")
    url = "https://api.twilio.com/2010-04-01/Accounts/" + account_sid + "/Messages.json"
    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "Authorization": "Basic " + auth,
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as response:
        if not 200 <= response.status < 300:
            raise RuntimeError("Twilio returned status " + str(response.status))


def send_whatsapp(to_phone, code):
    if send_whatsapp_with_webhook(to_phone, code):
        return
    send_whatsapp_with_twilio(to_phone, code)


def read_payload():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return {}
    return data


@app.get("/health")
def health():
    return jsonify({"ok": True, "service": "otp", "app": APP_NAME})


@app.post("/otp/email")
def otp_email():
    token_error = check_bearer_token()
    if token_error:
        return token_error
    data = read_payload()
    try:
        to_email = clean_email(data.get("to"))
        code = clean_code(data.get("code"))
    except ValueError as error:
        return json_error(str(error), 400)

    limit_error = check_rate_limits("email", to_email)
    if limit_error:
        return limit_error

    try:
        send_email(to_email, code)
    except ConfigError as error:
        app.logger.error(str(error))
        return json_error(str(error), 500)
    except (smtplib.SMTPException, OSError, TimeoutError) as error:
        app.logger.exception("Email OTP failed")
        return json_error("Email OTP failed to send.", 502)
    return jsonify({"ok": True, "channel": "email"})


@app.post("/otp/whatsapp")
def otp_whatsapp():
    token_error = check_bearer_token()
    if token_error:
        return token_error
    data = read_payload()
    try:
        to_phone = clean_phone(data.get("to"))
        code = clean_code(data.get("code"))
    except ValueError as error:
        return json_error(str(error), 400)

    limit_error = check_rate_limits("whatsapp", to_phone)
    if limit_error:
        return limit_error

    try:
        send_whatsapp(to_phone, code)
    except ConfigError as error:
        app.logger.error(str(error))
        return json_error(str(error), 500)
    except (urllib.error.URLError, OSError, RuntimeError, TimeoutError) as error:
        app.logger.exception("WhatsApp OTP failed")
        return json_error("WhatsApp OTP failed to send.", 502)
    return jsonify({"ok": True, "channel": "whatsapp"})
