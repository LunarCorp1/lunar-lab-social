import http from "node:http";
import crypto from "node:crypto";
import pg from "pg";

const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL || "";
const pool = DATABASE_URL ? new pg.Pool({ connectionString: DATABASE_URL, ssl: false }) : null;

async function init() {
  if (!pool) return;
  await pool.query(`
    create table if not exists users (
      id serial primary key,
      email text unique not null,
      name text not null,
      password_hash text not null,
      created_at timestamptz default now()
    );
    create table if not exists posts (
      id serial primary key,
      user_id integer not null references users(id) on delete cascade,
      body text not null,
      created_at timestamptz default now()
    );
    create table if not exists messages (
      id serial primary key,
      user_id integer not null references users(id) on delete cascade,
      body text not null,
      created_at timestamptz default now()
    );
    create table if not exists sessions (
      token text primary key,
      user_id integer not null references users(id) on delete cascade,
      created_at timestamptz default now()
    );
  `);
}

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}
function verifyPassword(password, stored) {
  const [salt, hash] = String(stored).split(":");
  if (!salt || !hash) return false;
  const candidate = crypto.scryptSync(password, salt, 64).toString("hex");
  return crypto.timingSafeEqual(Buffer.from(hash, "hex"), Buffer.from(candidate, "hex"));
}
function esc(s) { return String(s ?? "").replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;" }[c])); }
function parseCookies(req) {
  const out = {}; const raw = req.headers.cookie || "";
  raw.split(/;\s*/).forEach(p => { const i=p.indexOf("="); if(i>0) out[p.slice(0,i)] = decodeURIComponent(p.slice(i+1)); });
  return out;
}
async function readBody(req) {
  const chunks = []; for await (const c of req) chunks.push(c);
  const raw = Buffer.concat(chunks).toString("utf8");
  const params = new URLSearchParams(raw);
  return Object.fromEntries(params.entries());
}
async function currentUser(req) {
  if (!pool) return null;
  const token = parseCookies(req).session;
  if (!token) return null;
  const r = await pool.query("select u.id,u.email,u.name from sessions s join users u on u.id=s.user_id where s.token=$1", [token]);
  return r.rows[0] || null;
}
function redirect(res, location, cookie) {
  const headers = { Location: location };
  if (cookie) headers["Set-Cookie"] = cookie;
  res.writeHead(302, headers); res.end();
}
function html(res, status, body, cookie) {
  const headers = { "content-type": "text/html; charset=utf-8" };
  if (cookie) headers["Set-Cookie"] = cookie;
  res.writeHead(status, headers); res.end(body);
}

function layout(title, content, user) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title>
<style>
 body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#0b0f14;color:#e6edf3}
 .wrap{max-width:900px;margin:0 auto;padding:24px}
 .card{background:#121923;border:1px solid #263041;border-radius:12px;padding:18px;margin:14px 0}
 input,textarea{width:100%;padding:10px;border-radius:8px;border:1px solid #334155;background:#0b0f14;color:#e6edf3;box-sizing:border-box}
 button{padding:10px 14px;border-radius:8px;border:1px solid #3b82f6;background:#2563eb;color:white;cursor:pointer}
 .row{display:flex;gap:12px;align-items:center;justify-content:space-between;flex-wrap:wrap}
 a{color:#7dd3fc} .muted{color:#94a3b8} .ok{color:#3fb950} .bad{color:#f85149}
 .grid{display:grid;grid-template-columns:1fr 1fr;gap:16px} @media(max-width:800px){.grid{grid-template-columns:1fr}}
 .item{padding:10px 0;border-bottom:1px solid #223046} .item:last-child{border-bottom:none}
 small{color:#94a3b8}
</style></head><body><div class="wrap">
<div class="row"><div><h1 style="margin:0">Lunar Lab Social</h1><div class="muted">Deployed on Lunar Host · connected to Postgres</div></div>
<div>${user ? `<span class="muted">Signed in as <strong>${esc(user.name)}</strong></span> <form method="post" action="/logout" style="display:inline"><button type="submit">Log out</button></form>` : `<a href="/login">Log in</a> · <a href="/register">Create account</a>`}</div>
</div>
${content}
</div></body></html>`;
}

async function handle(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const method = req.method || "GET";
  const user = await currentUser(req).catch(() => null);

  if (url.pathname === "/health") {
    res.writeHead(200, {"content-type":"application/json"}); return res.end(JSON.stringify({ok:true, db: !!pool}));
  }

  if (!pool) {
    return html(res, 500, layout("DB not configured", `<div class="card"><p class="bad">DATABASE_URL is not set.</p><p class="muted">Set the DATABASE_URL env var to your Postgres connection string and redeploy.</p></div>`, null));
  }

  if (url.pathname === "/" && method === "GET") {
    const posts = (await pool.query("select p.id,p.body,p.created_at,u.name from posts p join users u on u.id=p.user_id order by p.id desc limit 20")).rows;
    const messages = (await pool.query("select m.id,m.body,m.created_at,u.name from messages m join users u on u.id=m.user_id order by m.id desc limit 20")).rows;
    const stats = (await pool.query("select (select count(*) from users) as users,(select count(*) from posts) as posts,(select count(*) from messages) as messages")).rows[0];
    return html(res, 200, layout("Home", `
      <div class="card"><p class="ok">Connected to database.</p><p class="muted">Users: ${stats.users} · Posts: ${stats.posts} · Messages: ${stats.messages}</p></div>
      <div class="grid">
        <div class="card">
          <h2>Posts</h2>
          ${user ? `<form method="post" action="/posts"><label>Write a post<textarea name="body" rows="3" required></textarea></label><p><button type="submit">Post</button></p></form>` : `<p class="muted">Log in to post.</p>`}
          ${posts.length ? posts.map(p => `<div class="item"><strong>${esc(p.name)}</strong> <small>${new Date(p.created_at).toLocaleString()}</small><div>${esc(p.body)}</div></div>`).join("") : `<p class="muted">No posts yet.</p>`}
        </div>
        <div class="card">
          <h2>Messages</h2>
          ${user ? `<form method="post" action="/messages"><label>Send a message<textarea name="body" rows="3" required></textarea></label><p><button type="submit">Send</button></p></form>` : `<p class="muted">Log in to send messages.</p>`}
          ${messages.length ? messages.map(m => `<div class="item"><strong>${esc(m.name)}</strong> <small>${new Date(m.created_at).toLocaleString()}</small><div>${esc(m.body)}</div></div>`).join("") : `<p class="muted">No messages yet.</p>`}
        </div>
      </div>`, user));
  }

  if (url.pathname === "/register" && method === "GET") {
    return html(res, 200, layout("Register", `<div class="card" style="max-width:480px"><h2>Create account</h2>
      <form method="post" action="/register"><label>Name<input name="name" required></label><p></p>
      <label>Email<input name="email" type="email" required></label><p></p>
      <label>Password<input name="password" type="password" required minlength="8"></label><p></p>
      <button type="submit">Create account</button></form>
      <p class="muted">Already have an account? <a href="/login">Log in</a></p></div>`, user));
  }
  if (url.pathname === "/register" && method === "POST") {
    const b = await readBody(req);
    const name = String(b.name||"").trim(); const email = String(b.email||"").trim().toLowerCase(); const password = String(b.password||"");
    if (!name || !email || password.length < 8) return html(res, 400, layout("Register", `<div class="card"><p class="bad">Name, email and password (8+ chars) are required.</p><p><a href="/register">Back</a></p></div>`, null));
    try {
      const r = await pool.query("insert into users (email,name,password_hash) values ($1,$2,$3) returning id", [email, name, hashPassword(password)]);
      const token = crypto.randomBytes(24).toString("hex");
      await pool.query("insert into sessions (token,user_id) values ($1,$2)", [token, r.rows[0].id]);
      return redirect(res, "/", `session=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax`);
    } catch (e) {
      const msg = String(e?.code) === "23505" ? "Email already registered." : "Could not create account.";
      return html(res, 400, layout("Register", `<div class="card"><p class="bad">${esc(msg)}</p><p><a href="/register">Back</a></p></div>`, null));
    }
  }
  if (url.pathname === "/login" && method === "GET") {
    return html(res, 200, layout("Log in", `<div class="card" style="max-width:480px"><h2>Log in</h2>
      <form method="post" action="/login"><label>Email<input name="email" type="email" required></label><p></p>
      <label>Password<input name="password" type="password" required></label><p></p>
      <button type="submit">Log in</button></form>
      <p class="muted">No account? <a href="/register">Create one</a></p></div>`, user));
  }
  if (url.pathname === "/login" && method === "POST") {
    const b = await readBody(req);
    const email = String(b.email||"").trim().toLowerCase(); const password = String(b.password||"");
    const r = await pool.query("select id,password_hash from users where email=$1", [email]);
    const u = r.rows[0];
    if (!u || !verifyPassword(password, u.password_hash)) return html(res, 401, layout("Log in", `<div class="card"><p class="bad">Invalid email or password.</p><p><a href="/login">Try again</a></p></div>`, null));
    const token = crypto.randomBytes(24).toString("hex");
    await pool.query("insert into sessions (token,user_id) values ($1,$2)", [token, u.id]);
    return redirect(res, "/", `session=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax`);
  }
  if (url.pathname === "/logout" && method === "POST") {
    const token = parseCookies(req).session;
    if (token) await pool.query("delete from sessions where token=$1", [token]).catch(()=>{});
    return redirect(res, "/", "session=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax");
  }
  if (url.pathname === "/posts" && method === "POST") {
    if (!user) return redirect(res, "/login");
    const b = await readBody(req); const body = String(b.body||"").trim().slice(0,500);
    if (body) await pool.query("insert into posts (user_id,body) values ($1,$2)", [user.id, body]);
    return redirect(res, "/");
  }
  if (url.pathname === "/messages" && method === "POST") {
    if (!user) return redirect(res, "/login");
    const b = await readBody(req); const body = String(b.body||"").trim().slice(0,500);
    if (body) await pool.query("insert into messages (user_id,body) values ($1,$2)", [user.id, body]);
    return redirect(res, "/");
  }

  return html(res, 404, layout("Not found", `<div class="card"><p>Page not found.</p><p><a href="/">Home</a></p></div>`, user));
}

init().then(() => {
  const server = http.createServer((req, res) => {
    handle(req, res).catch(err => {
      console.error(err);
      if (!res.headersSent) { res.writeHead(500, {"content-type":"text/plain"}); res.end("Internal error"); }
    });
  });
  server.listen(PORT, () => console.log("listening on " + PORT));
}).catch(err => { console.error("startup failed", err); process.exit(1); });
