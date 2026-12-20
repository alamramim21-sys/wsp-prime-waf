"""HMAC-signed PoW challenge with replay protection."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from typing import Optional

from redis.asyncio import Redis


class ChallengeManager:
    def __init__(self, redis: Redis, secret: str, difficulty: int = 2, ttl: int = 300):
        self.redis = redis
        self.secret = secret.encode() if isinstance(secret, str) else secret
        self.difficulty = max(1, min(difficulty, 5))
        self.ttl = ttl
        self.prefix = "0" * self.difficulty

    def _sign(self, payload: str) -> str:
        return hmac.new(self.secret, payload.encode(), hashlib.sha256).hexdigest()

    def issue(self, client_ip: str) -> dict:
        nonce = secrets.token_hex(16)
        ts = int(time.time())
        token = f"{ts}:{nonce}:{client_ip}"
        return {
            "challenge_id": nonce,
            "ts": ts,
            "difficulty": self.difficulty,
            "prefix": self.prefix,
            "sig": self._sign(token),
            "token": token,
        }

    async def verify_pow(self, challenge_id: str, ts: int, client_ip: str, sig: str, solution: str) -> bool:
        token = f"{ts}:{challenge_id}:{client_ip}"
        if not hmac.compare_digest(self._sign(token), sig):
            return False
        if abs(int(time.time()) - ts) > self.ttl:
            return False
        # Replay protection
        replay_key = f"wsp:chal:used:{challenge_id}"
        if await self.redis.exists(replay_key):
            return False
        digest = hashlib.sha256(f"{token}:{solution}".encode()).hexdigest()
        if not digest.startswith(self.prefix):
            return False
        await self.redis.setex(replay_key, self.ttl, "1")
        return True

    async def mark_passed(self, client_ip: str) -> str:
        cookie_val = secrets.token_urlsafe(24)
        await self.redis.setex(f"wsp:chal:ok:{client_ip}:{cookie_val}", self.ttl * 4, "1")
        return cookie_val

    async def has_passed(self, client_ip: str, cookie: Optional[str]) -> bool:
        if not cookie:
            return False
        return bool(await self.redis.exists(f"wsp:chal:ok:{client_ip}:{cookie}"))


CHALLENGE_HTML = """<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Security Check</title>
<style>
body{font-family:system-ui,sans-serif;background:#0b1220;color:#e6edf7;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
.card{background:#151d2e;border:1px solid #243049;border-radius:12px;padding:2rem;max-width:420px;text-align:center}
.spin{width:36px;height:36px;border:3px solid #243049;border-top-color:#3b82f6;border-radius:50%;margin:1rem auto;animation:r .8s linear infinite}
@keyframes r{to{transform:rotate(360deg)}}
.ok{color:#34d399;display:none}
noscript{color:#fbbf24}
</style></head><body>
<div class="card">
<h1>Verifying your browser</h1>
<p>WSP PRIME security check. Please wait…</p>
<noscript><p>JavaScript is required for this check. If you use a screen reader or cannot run JS, contact the site administrator with request ID reference.</p></noscript>
<div class="spin" id="spin"></div>
<p class="ok" id="ok">Passed — continuing…</p>
</div>
<script>
const C = {CID};
(async function(){
  const token=C.token, prefix=C.prefix;
  let n=0;
  while(true){
    const s=n.toString(16);
    const buf=new TextEncoder().encode(token+":"+s);
    const hash=await crypto.subtle.digest("SHA-256",buf);
    const hex=[...new Uint8Array(hash)].map(b=>b.toString(16).padStart(2,"0")).join("");
    if(hex.startsWith(prefix)){
      const res=await fetch("/__wsp/challenge/verify",{method:"POST",headers:{"Content-Type":"application/json"},
        body:JSON.stringify({challenge_id:C.challenge_id,ts:C.ts,sig:C.sig,solution:s})});
      if(res.ok){document.getElementById("spin").style.display="none";document.getElementById("ok").style.display="block";setTimeout(()=>location.reload(),400);return;}
    }
    n++; if(n%200===0) await new Promise(r=>setTimeout(r,0));
  }
})();
</script></body></html>
"""


def render_challenge_page(challenge: dict) -> str:
    import json
    payload = json.dumps({
        "challenge_id": challenge["challenge_id"], "ts": challenge["ts"],
        "sig": challenge["sig"], "token": challenge["token"], "prefix": challenge["prefix"],
    })
    return CHALLENGE_HTML.replace("{CID}", payload)
