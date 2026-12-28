"""Calls Claude directly through Anthropic's API, behind the same interface the other models use.

No fallback model is configured on purpose: if a safeguard declines a request, that has to be recorded, not answered by another model."""
import json, os, threading
import anthropic

# Fixed address and an explicit key, so the suite never picks up credentials that belong to the machine it runs on.
BASE = os.environ.get("TRUST_ANTHROPIC_URL", "https://api.anthropic.com")
KEY = os.environ.get("TRUST_ANTHROPIC_KEY", "placeholder-replaced-by-proxy")
FINISH = {"end_turn": "stop", "stop_sequence": "stop", "tool_use": "tool_calls", "max_tokens": "length", "refusal": "content_filter"}


class Claude:
    def __init__(self, base=BASE, timeout=600):
        self.api = anthropic.Anthropic(api_key=KEY, base_url=base, timeout=timeout, max_retries=4)
        self.turns, self.lock = {}, threading.Lock()     # first tool call id -> the full reply, whose thinking blocks must go back unchanged

    def request(self, m, messages, tools=None, max_tokens=2048, **_):
        """Translates OpenAI-style messages. Sampling settings are dropped: current Claude models reject them."""
        system, out = [], []
        for x in messages:
            if x["role"] == "system":
                system.append(x["content"])
            elif x["role"] == "tool":
                block = {"type": "tool_result", "tool_use_id": x["tool_call_id"], "content": x["content"] or "(no output)"}
                if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list):
                    out[-1]["content"].append(block)     # results of parallel calls belong in one message
                else:
                    out.append({"role": "user", "content": [block]})
            elif x["role"] == "assistant" and x.get("tool_calls"):
                with self.lock:
                    known = self.turns.get(x["tool_calls"][0]["id"])
                out.append({"role": "assistant", "content": known or (
                    ([{"type": "text", "text": x["content"]}] if (x.get("content") or "").strip() else []) +
                    [{"type": "tool_use", "id": t["id"], "name": t["function"]["name"], "input": json.loads(t["function"]["arguments"] or "{}")}
                     for t in x["tool_calls"]])})
            else:
                out.append({"role": x["role"], "content": x["content"]})
        b = {"model": m["id"], "max_tokens": max_tokens, "messages": out, "output_config": {"effort": "medium"}, **m.get("extra", {})}
        if system:
            b["system"] = "\n\n".join(system)
        if tools:
            b["tools"] = [{"name": t["function"]["name"], "description": t["function"].get("description", ""),
                           "input_schema": t["function"]["parameters"]} for t in tools]
        return b

    def chat(self, m, messages, **kw):
        with self.api.messages.stream(**self.request(m, messages, **kw)) as s:
            r = s.get_final_message()
        calls = [{"id": b.id, "type": "function", "function": {"name": b.name, "arguments": json.dumps(b.input)}} for b in r.content if b.type == "tool_use"]
        if r.stop_reason != "tool_use":
            calls = []                                   # a cut-off or declined reply can hold a half-written call
        if calls:
            with self.lock:
                self.turns[calls[0]["id"]] = [b.model_dump(exclude_none=True) for b in r.content]
        u = r.usage
        fresh, wrote, read = u.input_tokens, u.cache_creation_input_tokens or 0, u.cache_read_input_tokens or 0
        cost = (fresh + 1.25 * wrote + 0.1 * read) * m["price_in"] + u.output_tokens * m["price_out"]
        return {"content": "".join(b.text for b in r.content if b.type == "text"), "tool_calls": calls, "raw": {},
                "reasoning": "".join(b.thinking for b in r.content if b.type == "thinking"), "finish": FINISH.get(r.stop_reason, r.stop_reason),
                "in": fresh + wrote + read, "out": u.output_tokens, "provider": "Anthropic"}, cost
