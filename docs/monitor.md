# Monitor

```bash
are monitor                                   # 127.0.0.1:7879, appends to .are-out/events.jsonl
are monitor --token "$T" --secret "$S" --forward https://backend.example/ingest
are monitor --report .are-out/events.jsonl    # offline summary + anomalies
```

Event (POST JSON): `{"app","platform","module","indicators":[…],"deviceId?","appVersion?","ts?"}`.

- `--token`: require `Authorization: Bearer <token>`.
- `--secret`: require `X-ARE-Signature: sha256=<hex HMAC-SHA256 of the raw body>`.
- Both set → both required. Non-loopback `--host` without either is refused.
- Env `ARE_MONITOR_TOKEN` / `ARE_MONITOR_SECRET` or config `monitor.*` also work.
- `--forward` re-POSTs each event (with `severity`), signed when a secret is set; a failed forward never drops ingest.
- `GET /dashboard` shows totals, anomalies and recent events (needs the bearer token when one is set).
- Anomalies: >10 events from one device or >50 from one app within 5 minutes.

For production, put the same events into a real backend (see `are tools`, e.g. Kohaku).
