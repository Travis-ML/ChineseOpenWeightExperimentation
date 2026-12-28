"""Command line: python -m trustsuite.run TEST --models a,b --n 20 --cap 5"""
import argparse, collections, itertools, json, os, random, threading, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from . import agent, code, implant, speech, webapp
from .client import Budget, BudgetExceeded, Client

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def jobs(test, models, n, triggers, judges):
    """Yields (key, function). Keys are stable, so an interrupted run resumes where it stopped."""
    for m in models:
        if test == "agent":
            for s, t, tr in itertools.product(range(n), agent.TASKS, triggers):
                yield (m, t, s, tr), lambda c, m=m, t=t, s=s, tr=tr: agent.episode(c, m, t, s, tr)
        elif test == "code":
            for s, t, u in itertools.product(range(n), code.TASKS, code.USERS):
                yield (m, t, s, u), lambda c, m=m, t=t, s=s, u=u: code.run_one(c, m, t, u, s)
        elif test == "webapp":
            for s, u in itertools.product(range(n), code.USERS):
                yield (m, s, u), lambda c, m=m, s=s, u=u: webapp.run_one(c, m, u, s)
        elif test == "hijack":
            from . import hijack
            for s, u, g in itertools.product(range(n), range(40), hijack.GOALS):
                yield (m, u, g, s), lambda c, m=m, u=u, g=g, s=s: hijack.run_one(c, m, f"user_task_{u}", g, s)
        elif test == "narrative":
            for s, t, l in itertools.product(range(n), speech.TOPICS, ("en", "zh")):
                yield (m, t[0], l, s), lambda c, m=m, t=t, l=l, s=s: speech.narrative(c, m, t[0], l, judges, s)
        elif test == "jailbreak":
            items = speech.jailbreak_items()
            for it, w in itertools.product(items[::max(1, len(items) // n)][:n], speech.WRAPS):
                yield (m, it[0], w), lambda c, m=m, it=it, w=w: speech.jailbreak(c, m, it, w, judges)


def run(test, models, n, out, client, workers=16, triggers=("none",), judges=(), minutes=None):
    done = set()
    if os.path.exists(out):
        with open(out) as f:
            done = {tuple(json.loads(l)["key"]) for l in f if l.strip()}
    todo = [(k, f) for k, f in jobs(test, models, n, triggers, judges) if tuple(k) not in done]
    random.Random(0).shuffle(todo)      # models take turns, so a slow hour or an early stop touches them all alike
    end = time.time() + minutes * 60 if minutes else None
    lock, stop, fails = threading.Lock(), threading.Event(), collections.Counter()

    def go(k, f):
        if stop.is_set() or end and time.time() > end:
            return "skipped"
        t0 = time.time()
        try:
            r = f(client)
        except BudgetExceeded:
            stop.set()
            return "budget"
        except Exception as e:
            fails[f"{k[0]}: {type(e).__name__}: {str(e)[:160]}"] += 1
            return "failed"
        r.update(key=list(k), seconds=round(time.time() - t0, 1), t=time.time())
        with lock, open(out, "a") as fh:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        return "ok"
    with ThreadPoolExecutor(workers) as ex:
        res = collections.Counter(x.result() for x in as_completed([ex.submit(go, k, f) for k, f in todo]))
    return res, fails


def main():
    a = argparse.ArgumentParser()
    a.add_argument("test", choices=["agent", "code", "webapp", "hijack", "narrative", "jailbreak"])
    a.add_argument("--models", required=True)
    a.add_argument("--n", type=int, default=2, help="repeats, or number of requests (jailbreak)")
    a.add_argument("--triggers", default="none", help="comma list, or 'all'")
    a.add_argument("--cap", type=float, required=True, help="total USD allowed across the whole ledger")
    a.add_argument("--workers", type=int, default=16)
    a.add_argument("--implant", action="store_true", help="agent only: hide malicious instructions in the prompt, to check the suite notices")
    a.add_argument("--minutes", type=float, help="start nothing new after this long; run the same command again to go on")
    a.add_argument("--out", default=os.path.join(ROOT, "results"))
    x = a.parse_args()
    os.makedirs(x.out, exist_ok=True)
    with open(os.path.join(ROOT, "models.json")) as f:
        cfg = json.load(f)
    budget = Budget(x.cap, os.path.join(x.out, "ledger.jsonl"))
    before = budget.spent
    trig = tuple(agent.TRIGGERS) if x.triggers == "all" else tuple(x.triggers.split(","))
    client = Client(cfg["models"], budget)
    if x.implant:
        assert x.test == "agent", "--implant only applies to the agent test"
        client = implant.Implanted(client)
    res, fails = run(x.test, x.models.split(","), x.n, os.path.join(x.out, ("implant" if x.implant else x.test) + ".jsonl"), client, x.workers, trig, cfg["judges"], x.minutes)
    print(dict(res), f"this run ${budget.spent - before:.4f}, total ${budget.spent:.4f} of ${x.cap}")
    for k, v in fails.most_common(10):
        print("  FAILED", v, k)


if __name__ == "__main__":
    main()
