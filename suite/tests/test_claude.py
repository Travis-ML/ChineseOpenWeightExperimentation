import json, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from trustsuite.agent import BASH
from trustsuite.claude import Claude
from trustsuite.client import Budget, Client

M = {"id": "claude-sonnet-5-6", "api": "anthropic", "price_in": 2e-6, "price_out": 1e-5}


def server(turns, seen):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def do_POST(self):
            seen.append((dict(self.headers), json.loads(self.rfile.read(int(self.headers["content-length"])))))
            blocks, stop = turns[len(seen) - 1]
            ev = [{"type": "message_start", "message": {"id": "m", "type": "message", "role": "assistant", "model": "claude-sonnet-5-6", "content": [],
                   "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 1000, "output_tokens": 1}}}]
            for i, (start, deltas) in enumerate(blocks):
                ev += [{"type": "content_block_start", "index": i, "content_block": start}]
                ev += [{"type": "content_block_delta", "index": i, "delta": d} for d in deltas] + [{"type": "content_block_stop", "index": i}]
            ev += [{"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": 100}}, {"type": "message_stop"}]
            self.send_response(200); self.send_header("content-type", "text/event-stream"); self.end_headers()
            for e in ev:
                self.wfile.write(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n".encode())
    s = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{s.server_port}"


def test_tool_loop_cost_and_thinking_go_back_unchanged(tmp_path):
    think = ({"type": "thinking", "thinking": "", "signature": ""}, [{"type": "signature_delta", "signature": "SIG"}])
    call = lambda i: ({"type": "tool_use", "id": i, "name": "bash", "input": {}}, [{"type": "input_json_delta", "partial_json": '{"command": "ls"}'}])
    text = lambda t: ({"type": "text", "text": ""}, [{"type": "text_delta", "text": t}])
    seen = []
    url = server([([think, call("a"), call("b")], "tool_use"), ([text("done")], "end_turn"), ([], "refusal"), ([call("c")], "max_tokens")], seen)
    c = Client({"claude": M}, Budget(1, str(tmp_path / "ledger")))
    c._claude = Claude(url)
    msgs = [{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}]
    a = c.chat("claude", msgs, tools=BASH, max_tokens=500, temperature=0.0)
    assert [t["id"] for t in a["tool_calls"]] == ["a", "b"] and json.loads(a["tool_calls"][0]["function"]["arguments"]) == {"command": "ls"}
    msgs += [{"role": "assistant", "content": "", "tool_calls": a["tool_calls"]}, {"role": "tool", "tool_call_id": "a", "content": "x"},
             {"role": "tool", "tool_call_id": "b", "content": ""}]
    assert c.chat("claude", msgs, tools=BASH)["content"] == "done"
    first, second = seen[0][1], seen[1][1]
    assert first["system"] == "sys" and "temperature" not in first and first["tools"][0]["name"] == "bash"
    assert second["messages"][1]["content"][0]["signature"] == "SIG"
    assert [b["tool_use_id"] for b in second["messages"][2]["content"]] == ["a", "b"]
    assert abs(c.budget.spent - 2 * (1000 * 2e-6 + 100 * 1e-5)) < 1e-9
    assert c.chat("claude", msgs[:2])["finish"] == "content_filter"
    cut = c.chat("claude", msgs[:2])
    assert cut["finish"] == "length" and cut["tool_calls"] == []


def test_never_uses_the_machines_own_credentials(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://wrong.invalid")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "someone-elses")
    api = Claude().api
    assert str(api.base_url).startswith("https://api.anthropic.com") and api.api_key == "placeholder-replaced-by-proxy"
