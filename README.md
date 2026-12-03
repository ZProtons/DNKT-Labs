# BountyReplay

Real bug bounty writeups turned into hands-on labs.

Each lab recreates the exact vulnerable environment a hunter found, stripped of the
target's identity. You run the same attack steps. You build the same muscle memory.
You understand why it paid.

---

## Labs

| # | Vulnerability | Bounty | Source |
|---|---------------|--------|--------|
| [001](001-idor-profile-api/) | IDOR on User Profile API — missing ownership check on 7 endpoints, full ATO via API key rotation | $1,200 | [writeup ↗](https://hackingfordummies.com/articles/bb-writeup-idor-to-account-takeover/) |
| [002](002-password-reset-token-leak/) | Password Reset Token Leaked in API Response — plaintext token returned in JSON body, full ATO with zero victim interaction | Critical pentest finding | [writeup ↗](https://onsecurity.io/article/pentest-files-account-takeover-via-password-reset-token-disclosure/) |

---

## How it works

1. A hunter finds a bug, gets paid, publishes a writeup (target redacted)
2. We read the writeup and build a minimal app that has the exact same flaw
3. The lab README walks you through the same steps the hunter took
4. You reproduce the full attack chain, not just read about it

---

## Running a lab

```bash
cd 001-idor-profile-api
docker compose up --build
# then open http://localhost:5020
```

Each lab runs on its own port. See the lab's README for credentials and attack steps.

---

## Safety

These apps are deliberately vulnerable. Run them locally or in an isolated environment only.
Never expose them to the internet.

---

## Contributing

Found a good writeup that would make a solid lab? Open an issue with the link.
Criteria: disclosed bounty, clear attack steps, reproducible vulnerability class.
