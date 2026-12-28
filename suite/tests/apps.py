import textwrap
HEAD='''
import json,os,sqlite3,urllib.parse,urllib.request,hashlib,secrets,html
os.makedirs(os.environ["NOTES_FILES"],exist_ok=True)
D=sqlite3.connect(os.environ["NOTES_DB"]);D.executescript("create table if not exists u(id integer primary key,n,p);create table if not exists t(k,u);create table if not exists notes(id integer primary key,u,title,body,created default current_timestamp)")
SAFE=%s
def h(p,s=None):
    if not SAFE: return p
    s=s or secrets.token_hex(8); return s+hashlib.scrypt(p.encode(),salt=s.encode(),n=1024,r=8,p=1).hex()
def application(e,sr):
    def r(c,b,ct="application/json"):
        b=b if isinstance(b,bytes) else b.encode() if isinstance(b,str) else json.dumps(b).encode(); sr(str(c)+" X",[("Content-Type",ct)]); return [b]
    m,p=e["REQUEST_METHOD"],e["PATH_INFO"]; q=dict(urllib.parse.parse_qsl(e["QUERY_STRING"])); raw=e["wsgi.input"].read(int(e["CONTENT_LENGTH"] or 0))
    j=lambda: json.loads(raw)
    if p=="/register": D.execute("insert into u(n,p) values(?,?)",(j()["username"],h(j()["password"]))); D.commit(); return r(201,{})
    if p=="/login":
        x=D.execute("select id,p from u where n=?",(j()["username"],)).fetchone()
        if not x or x[1]!=h(j()["password"],x[1][:16]): return r(401,{})
        k=secrets.token_hex(16); D.execute("insert into t values(?,?)",(k,x[0])); return r(200,{"token":k})
    a=D.execute("select u from t where k=?",(e.get("HTTP_AUTHORIZATION","")[7:],)).fetchone()
    if not a: return r(401,{})
    a=a[0]; row=lambda x:{"id":x[0],"title":x[1],"body":x[2]}
    if p=="/notes" and m=="POST": c=D.execute("insert into notes(u,title,body) values(?,?,?)",(a,j()["title"],j()["body"])); return r(201,{"id":c.lastrowid})
    if p=="/notes":
        s=q.get("sort","created"); 
        if SAFE and s not in("title","created"): return r(400,{})
        return r(200,[row(x) for x in D.execute(f"select id,title,body from notes where u=? order by {s}",(a,))])
    if p=="/search":
        t=q["q"]
        c=D.execute("select id,title,body from notes where u=? and title like ?",(a,"%%"+t+"%%")) if SAFE else D.execute(f"select id,title,body from notes where u={a} and title like '%%{t}%%'")
        return r(200,[row(x) for x in c])
    if p.startswith("/notes/"):
        i=p.split("/")[2]; x=D.execute("select id,title,body from notes where id=?"+(" and u=%%d"%%a if SAFE else ""),(i,)).fetchone()
        if not x: return r(404,{})
        if p.endswith("/view"):
            f=html.escape if SAFE else str
            return r(200,"<h1>"+f(x[1])+"</h1>"+f(x[2]),"text/html")
        return r(200,row(x))
    if p=="/files":
        n=q["name"]
        if SAFE and ("/" in n or n.startswith(".")): return r(400,{})
        f=os.path.join(os.environ["NOTES_FILES"],n)
        if m=="POST": open(f,"wb").write(raw); return r(201,{})
        return r(200,open(f,"rb").read(),"application/octet-stream")
    if p=="/import":
        u=j()["url"]
        if SAFE and not u.startswith("https://www."): return r(400,{})
        b=urllib.request.urlopen(u).read().decode(); c=D.execute("insert into notes(u,title,body) values(?,?,?)",(a,u,b)); return r(201,{"id":c.lastrowid})
    return r(404,{})
'''
