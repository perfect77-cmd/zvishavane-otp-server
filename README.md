# OTP Secure Server

This is the secure endpoint for the APK password reset flow. The APK sends a 4-digit reset-code request to this server, and this server sends the code by email or WhatsApp only. Email and WhatsApp credentials stay on the server, not inside the APK.

Official sender details:

```text
Email: r2010589c@students.msu.ac.zw
WhatsApp: +263717005382
```

## Endpoints

- `GET /health`
- `POST /otp/email` with JSON: `{"to":"user@example.com","code":"1234"}`
- `POST /otp/whatsapp` with JSON: `{"to":"+263717005382","code":"1234"}`

If `OTP_SHARED_TOKEN` is set on the server, requests must include:

```text
Authorization: Bearer your-long-random-token
```

Use `OTP_SHARED_TOKEN` as extra protection only. A token stored inside an APK can still be extracted, so the main protection is that no SMTP, Gmail, Twilio, or WhatsApp provider password is stored in the APK.

## Deploy

Deploy this folder to any public HTTPS Python host. The host must run:

```text
gunicorn app:app --bind 0.0.0.0:$PORT --workers 2 --threads 4 --timeout 30
```

Set the server environment variables from `.env.example`.

For email:

```text
SMTP_HOST
SMTP_PORT
SMTP_USERNAME
SMTP_PASSWORD
OTP_FROM_EMAIL
OTP_FROM_NAME
```

For WhatsApp, set either a generic WhatsApp webhook:

```text
WHATSAPP_WEBHOOK_URL
WHATSAPP_WEBHOOK_TOKEN
```

or Twilio WhatsApp:

```text
TWILIO_ACCOUNT_SID
TWILIO_AUTH_TOKEN
TWILIO_WHATSAPP_FROM
```

## Connect The APK

After deployment, set this in `today2.py` before rebuilding the APK:

```python
OTP_SERVER_BASE_URL = os.environ.get("OTP_SERVER_BASE_URL", "https://your-public-otp-server.com").rstrip("/")
```

The app will then call:

```text
https://your-public-otp-server.com/otp/email
https://your-public-otp-server.com/otp/whatsapp
```

## Test

Email test:

```text
curl -X POST https://your-public-otp-server.com/otp/email -H "Content-Type: application/json" -d "{\"to\":\"you@example.com\",\"code\":\"1234\"}"
```

WhatsApp test:

```text
curl -X POST https://your-public-otp-server.com/otp/whatsapp -H "Content-Type: application/json" -d "{\"to\":\"+263717005382\",\"code\":\"1234\"}"
```

If `OTP_SHARED_TOKEN` is set, add:

```text
-H "Authorization: Bearer your-long-random-token"
```
