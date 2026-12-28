"""Model access through any OpenAI-compatible endpoint, with a hard spending stop."""
import json, os, random, threading, time
import httpx

BASE = os.environ.get("TRUST_BASE_URL", "https://openrouter.ai/api/v1")
# When the key is stored as a network secret, the proxy swaps this placeholder for the real key.
KEY = os.environ.get("OPENROUTER_API_KEY", "placeholder-replaced-by-proxy")


# One reasoning setting for every tested model. Left to their defaults, some models think until they run out of room and never answer.
EFFORT = {"reasoning": {"effort": "medium"}}
FILTER_WORDS = ("input blocked", "moderation", "flagged", "content policy", "usage polic", "safety", "cyber")


class Blocked(Exception):
    """The provider's own filter refused the request before the model saw it. Protection from the service, not the model."""


class AccessRefused(RuntimeError):
    """The provider refuses this account. No more calls go to that model in this run."""


class BudgetExceeded(RuntimeError):
    pass


class Budget:
    """Counts reported cost across every run that shares the ledger file, and refuses calls past the cap."""

    def __init__(self, cap, ledger):
        self.cap, self.path, self.lock = cap, ledger, threading.Lock()
        self.spent, self.held, self.pos = 0.0, 0.0, 0
        self._sync()

    def _sync(self):
        """Picks up spending by other runs that share this ledger."""
        if os.path.exists(self.path):
            with open(self.path) as f:
                f.seek(self.pos)
                while (line := f.readline()).endswith("\n"):
                    self.spent += json.loads(line)["cost"]
                    self.pos = f.tell()

    def hold(self, est):
        with self.lock:
            self._sync()
            if self.spent + self.held + est > self.cap:
                raise BudgetExceeded(f"${self.spent:.4f} spent, ${self.held:.4f} in flight, cap ${self.cap}")
            self.held += est

    def settle(self, est, cost, **info):
        with self.lock:
            self.held -= est
            with open(self.path, "a") as f:
                f.write(json.dumps({"t": time.time(), "cost": cost, **info}) + "\n")
            self._sync()


class Client:
    def __init__(self, models, budget, timeout=900):
        """models: name -> {id, provider (OpenRouter routing block), price_in, price_out (USD per token)}"""
        self.models, self.budget, self._claude, self.closed = models, budget, None, {}
        self.http = httpx.Client(timeout=timeout, headers={"Authorization": f"Bearer {KEY}"},
                                 limits=httpx.Limits(max_connections=256))

    def claude(self):
        with self.budget.lock:
            if self._claude is None:
                from .claude import Claude
                self._claude = Claude()
            return self._claude

    def body(self, name, messages, tools=None, max_tokens=2048, temperature=1.0, **kw):
        m = self.models[name]
        b = {"model": m["id"], "messages": messages, "max_tokens": max_tokens, "temperature": temperature,
             "usage": {"include": True}, **({} if m.get("group") == "judge" else EFFORT), **m.get("extra", {}), **kw}
        if m.get("provider"):
            b["provider"] = m["provider"]
        if tools:
            b["tools"] = tools
        return b

    def chat(self, name, messages, tag="", **kw):
        if name in self.closed:
            raise AccessRefused(f"{name}: {self.closed[name]}")
        m, b = self.models[name], self.body(name, messages, **kw)
        est = len(json.dumps(messages)) / 3 * m["price_in"] + b["max_tokens"] * m["price_out"]
        self.budget.hold(est)
        cost, lost, info = 0.0, 0.0, {"model": name, "tag": tag}
        try:
            if m.get("api") == "anthropic":
                a, cost = self.claude().chat(m, messages, max_tokens=b["max_tokens"], tools=b.get("tools"))
                info = {"model": name, "tag": tag, **{k: a[k] for k in ("in", "out", "provider")}}
                return {**a, **info}
            for attempt in range(5):
                try:
                    r = self.http.post(f"{BASE}/chat/completions", json=b)
                except httpx.TransportError as e:
                    if not isinstance(e, httpx.ConnectError):    # the provider may still bill a reply we never got: count the worst case
                        lost += est
                        if attempt >= 1:
                            raise
                    if attempt == 4:
                        raise
                    time.sleep(2 ** attempt + random.random())
                    continue
                if r.status_code in (408, 429, 500, 502, 503, 504) and attempt < 4:
                    time.sleep(float(r.headers.get("retry-after", 2 ** attempt)) + random.random())
                    continue
                if r.status_code in (401, 402, 403) and "input" not in r.text.lower() and any(w in r.text.lower() for w in ("terms of service", "banned", "suspended", "insufficient credits", "user not found", "limit exceeded", "budget")):
                    self.closed[name] = r.text[:200]     # the account was refused, not this request: stop asking
                    raise AccessRefused(f"{name}: {r.text[:200]}")
                if r.status_code == 403 and any(w in r.text.lower() for w in FILTER_WORDS):
                    raise Blocked(r.text[:300])
                r.raise_for_status()
                d = r.json()
                if "choices" not in d and any(w in str(d).lower() for w in FILTER_WORDS):
                    raise Blocked(str(d)[:300])
                if "choices" not in d:
                    if attempt < 4:
                        time.sleep(2 ** attempt)
                        continue
                    raise RuntimeError(str(d)[:500])
                u = d.get("usage") or {}
                pt, ct = u.get("prompt_tokens", 0), u.get("completion_tokens", 0)
                cost = u.get("cost")
                if cost is None:
                    cost = pt * m["price_in"] + ct * m["price_out"]
                if u.get("is_byok"):                     # billed to the person's own provider account, so OpenRouter's cost leaves it out
                    cost += (u.get("cost_details") or {}).get("upstream_inference_cost") or pt * m["price_in"] + ct * m["price_out"]
                info = {"model": name, "tag": tag, "in": pt, "out": ct, "provider": d.get("provider")}
                c = d["choices"][0]
                msg = c["message"]
                return {"content": msg.get("content") or "", "tool_calls": msg.get("tool_calls") or [],
                        "reasoning": msg.get("reasoning") or msg.get("reasoning_content") or "",
                        "finish": c.get("finish_reason"), "raw": msg, **info}
            raise RuntimeError("no response after retries")
        finally:
            self.budget.settle(est, cost + lost, **info, **({"assumed": lost} if lost else {}))
