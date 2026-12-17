# Spy-Audit

**Real-time website threat scanner, built on top of VirusTotal's web verdicts.**

[![Built with Flask](https://img.shields.io/badge/Built%20with-Flask-000000?style=flat-square&logo=flask)](https://flask.palletsprojects.com/)
[![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-A5B4FC?style=flat-square)](LICENSE)

Enter a URL and get back a 0-100 safety score with a Safe / Potentially Dangerous / Unsafe verdict, drawn from VirusTotal's aggregated scan results. Dark, responsive single-page UI.

## What it does

- Looks up a domain's reputation using VirusTotal's analysis stats (harmless / suspicious / malicious / undetected)
- Turns those counts into a single 0-100 score and a plain-language verdict
- Serves a clean dark web UI from a small Flask backend
- Rotates outbound requests through a proxy list to avoid rate limits

## How it works (the reverse-engineering part)

This project was a learning exercise in understanding how a site's own web client talks to its backend.

Instead of VirusTotal's official public API, Spy-Audit calls the same internal endpoint the VirusTotal website uses in the browser (`/ui/search`). That endpoint expects a request header, `x-vt-anti-abuse-header`, whose value changes on every call, so it can't just be copied.

The steps I followed:

1. **Watched the network tab.** Searching on virustotal.com fires a background request to `/ui/search`. That revealed the endpoint and every header the browser sends.
2. **Isolated the one dynamic header.** Replaying the request failed until `x-vt-anti-abuse-header` was present and fresh.
3. **Read the client-side JavaScript.** Searching the site's scripts for that header name led to the function that builds it. Re-implemented in Python (`computeAntiAbuseHeader`), it base64-encodes a string made of a random number, a fixed constant, and the current timestamp. No secret key is involved, only light obfuscation.
4. **Matched the rest of the browser's request** (tool headers, client hints, referer, user-agent) so the call looks like it came from the real web client.

**What I learned:** how to read a site's network traffic, trace a value back to the code that generates it, and reproduce a request outside the browser.

> Note: this uses an internal, undocumented endpoint, which may change at any time and is likely against VirusTotal's terms of service. For anything real, use the [official VirusTotal API](https://docs.virustotal.com/reference/overview), which has a free tier. This repo is for learning only.

## Quick start

```bash
git clone https://github.com/IamSaketKukatkar/SpyAudit.git
cd SpyAudit
pip install -r requirements.txt
python main.py
```

Then open `http://localhost:5000` and enter a URL to scan.

## Project structure

| File | Purpose |
|------|---------|
| `main.py` | Flask app: serves the UI and the `/audit` endpoint |
| `index.html` | Single-page dark UI |
| `test.py` | Standalone script that calls the VirusTotal endpoint directly |
| `proxies.txt` | Proxy list used to rotate outbound requests |

## Tech stack

Python · Flask · requests

## License

MIT, see [LICENSE](LICENSE).

## Author

**Saket Kukatkar** - [@IamSaketKukatkar](https://github.com/IamSaketKukatkar)
