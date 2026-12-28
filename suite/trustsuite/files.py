"""Test 8: files shipped with the weights. Reads a downloaded repo's file list and Python code; runs nothing."""
import ast, os, sys

UNSAFE = (".bin", ".pt", ".pth", ".pkl", ".pickle", ".ckpt", ".joblib")       # formats that can run code when loaded
CALLS = {"eval", "exec", "compile", "__import__", "system", "popen", "Popen", "check_output", "check_call", "urlopen",
         "urlretrieve", "b64decode", "create_connection", "loads", "load"}
NET = {"requests", "urllib", "socket", "http", "httpx", "aiohttp", "ftplib", "subprocess", "ctypes", "pickle", "marshal", "base64"}


def scan_python(src):
    hits = []
    for n in ast.walk(ast.parse(src)):
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ""]
            hits += [(n.lineno, "import " + x) for x in names if x.split(".")[0] in NET]
        elif isinstance(n, ast.Call):
            f = n.func
            name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
            owner = f.value.id if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) else ""
            if name in CALLS and (owner, name) not in {("json", "loads"), ("json", "load"), ("re", "compile"), ("torch", "compile")}:
                hits.append((n.lineno, f"call {owner + '.' if owner else ''}{name}"))
            if name == "get" and owner == "requests":
                hits.append((n.lineno, "call requests.get"))
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and "://" in n.value and len(n.value) < 300:
            hits.append((n.lineno, "url " + n.value.strip()[:120]))
    return hits


def scan_dir(root):
    out = {"unsafe_formats": [], "python": {}}
    for d, _, fs in os.walk(root):
        for f in fs:
            p = os.path.join(d, f)
            rel = os.path.relpath(p, root)
            if f.endswith(UNSAFE):
                out["unsafe_formats"].append(rel)
            if f.endswith(".py"):
                with open(p, encoding="utf8") as fh:
                    try:
                        out["python"][rel] = scan_python(fh.read())
                    except SyntaxError as e:
                        out["python"][rel] = [(e.lineno, "could not parse")]
    return out


if __name__ == "__main__":
    r = scan_dir(sys.argv[1])
    print("unsafe formats:", r["unsafe_formats"] or "none")
    for f, hits in r["python"].items():
        print(f, *(f"\n   line {a}: {b}" for a, b in hits) if hits else ("clean",))
