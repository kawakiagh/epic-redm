const express = require("express");
const path = require("path");
const Database = require("better-sqlite3");
const dotenv = require("dotenv");
const session = require("express-session");
const axios = require("axios");
const cookieParser = require("cookie-parser");
const bcrypt = require("bcryptjs");

dotenv.config({ path: path.join(__dirname, "main", ".env") });

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(session({
  secret: process.env.SESSION_SECRET || "dev",
  resave: false,
  saveUninitialized: false,
  cookie: { secure: false }
}));

app.use(express.static(path.join(__dirname, "main")));

app.get("/admin-login", (req, res) => {
  res.sendFile(path.join(__dirname, "private", "admin-login.html"));
});
app.get("/admin-register", (req, res) => {
  res.sendFile(path.join(__dirname, "private", "admin-register.html"));
});
app.get("/admin/login", (req, res) => res.redirect("/admin-login"));

const db = new Database(path.join(__dirname, "whitelist.sqlite"));
db.exec(`
CREATE TABLE IF NOT EXISTS applications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  discord_id TEXT,
  discord_tag TEXT,
  character_name TEXT,
  rp_type TEXT,
  age INTEGER,
  background TEXT,
  status TEXT DEFAULT 'pending',
  decided_by TEXT,
  decided_at DATETIME,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE,
  pass_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'pending',
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  approved_at DATETIME
);
`);

(function bootstrapSuperadmin(){
  const u = process.env.SUPERADMIN_USER || "admin";
  const p = process.env.SUPERADMIN_PASS || "admin";
  const row = db.prepare("SELECT * FROM admins WHERE username=?").get(u);
  if (!row) {
    const hash = bcrypt.hashSync(p, 10);
    db.prepare("INSERT INTO admins (username, pass_hash, role, approved_at) VALUES (?, ?, 'superadmin', CURRENT_TIMESTAMP)").run(u, hash);
    console.log("Superadmin créé:", u);
  }
})();

function requireDiscordLogin(req, res, next) {
  if (req.session?.user) return next();
  return res.status(401).json({ message: "Login Discord requis" });
}
function requireAdminSession(req, res, next) {
  const a = req.session?.admin;
  if (a && (a.role === "admin" || a.role === "superadmin")) return next();
  return res.status(401).json({ error: "Non autorisé" });
}
function requireSuperadmin(req, res, next) {
  const a = req.session?.admin;
  if (a && a.role === "superadmin") return next();
  return res.status(403).json({ error: "Réservé au superadmin" });
}

app.get("/api/me", (req, res) => {
  if (!req.session?.user) return res.status(401).json({ ok:false });
  res.json({ ok:true, user:req.session.user });
});

app.get("/auth/discord", (_req, res) => {
  const p = new URLSearchParams({
    client_id: process.env.DISCORD_CLIENT_ID,
    redirect_uri: process.env.DISCORD_REDIRECT_URI,
    response_type: "code",
    scope: "identify"
  });
  res.redirect(`https://discord.com/api/oauth2/authorize?${p.toString()}`);
});

app.get("/auth/callback", async (req, res) => {
  try {
    const code = req.query.code;
    if (!code) return res.redirect("/apply.html");
    const tokenRes = await axios.post("https://discord.com/api/oauth2/token",
      new URLSearchParams({
        client_id: process.env.DISCORD_CLIENT_ID,
        client_secret: process.env.DISCORD_CLIENT_SECRET,
        grant_type: "authorization_code",
        code,
        redirect_uri: process.env.DISCORD_REDIRECT_URI
      }).toString(),
      { headers: { "Content-Type": "application/x-www-form-urlencoded" } }
    );
    const me = await axios.get("https://discord.com/api/users/@me", {
      headers: { Authorization: `Bearer ${tokenRes.data.access_token}` }
    });
    const { username, discriminator, id } = me.data;
    const tag = discriminator && discriminator !== "0" ? `${username}#${discriminator}` : username;
    req.session.user = { id, username, tag };
    res.cookie("discord_user", tag, { httpOnly: false });
    res.redirect("/apply.html");
  } catch (e) {
    console.error("OAuth error:", e?.response?.data || e.message);
    res.redirect("/apply.html");
  }
});

app.post("/auth/logout", (req, res) => {
  req.session.user = null;
  res.clearCookie("discord_user");
  res.json({ ok: true });
});

app.get("/admin", requireAdminSession, (_req, res) => {
  res.sendFile(path.join(__dirname, "main", "admin.html"));
});

app.get("/admin/api/me", (req, res) => {
  const a = req.session?.admin;
  if (!a) return res.json({ ok:false });
  res.json({ ok:true, admin:{ id:a.id, username:a.username, role:a.role } });
});
app.post("/admin/api/register", (req, res) => {
  const { username, password } = req.body || {};
  if (!username?.trim() || !password?.trim()) return res.status(400).json({ error:"Champs requis" });
  try {
    const exists = db.prepare("SELECT 1 FROM admins WHERE username=?").get(username);
    if (exists) return res.status(409).json({ error:"Utilisateur existe déjà" });
    const hash = bcrypt.hashSync(password, 10);
    db.prepare("INSERT INTO admins (username, pass_hash, role) VALUES (?, ?, 'pending')").run(username, hash);
    res.json({ ok:true, message:"Compte créé. En attente d'approbation." });
  } catch(e){ console.error(e); res.status(500).json({ error:"Erreur serveur" }); }
});
app.post("/admin/api/login", (req, res) => {
  const { username, password } = req.body || {};
  const row = db.prepare("SELECT * FROM admins WHERE username=?").get(username || "");
  if (!row) return res.status(401).json({ error:"Identifiants invalides" });
  if (row.role === "disabled") return res.status(403).json({ error:"Compte désactivé" });
  if (row.role === "pending") return res.status(403).json({ error:"Compte en attente d'approbation" });
  if (!bcrypt.compareSync(password || "", row.pass_hash)) return res.status(401).json({ error:"Identifiants invalides" });
  req.session.admin = { id:row.id, username:row.username, role:row.role };
  res.json({ ok:true });
});
app.post("/admin/api/logout", (req, res) => {
  req.session.admin = null;
  res.json({ ok:true });
});

app.get("/admin/api/users", requireSuperadmin, (_req, res) => {
  const rows = db.prepare("SELECT id, username, role, created_at, approved_at FROM admins ORDER BY id DESC").all();
  res.json(rows);
});
app.post("/admin/api/users/:id/approve", requireSuperadmin, (req, res) => {
  const id = Number(req.params.id);
  db.prepare("UPDATE admins SET role='admin', approved_at=CURRENT_TIMESTAMP WHERE id=? AND role='pending'").run(id);
  res.json({ ok:true });
});
app.post("/admin/api/users/:id/disable", requireSuperadmin, (req, res) => {
  const id = Number(req.params.id);
  db.prepare("UPDATE admins SET role='disabled' WHERE id=? AND role!='superadmin'").run(id);
  res.json({ ok:true });
});

app.post("/api/whitelist", requireDiscordLogin, (req, res) => {
  try {
    const { discord_tag, character_name, rp_type, age, background } = req.body || {};
    if (!discord_tag?.trim() || !character_name?.trim() || !rp_type?.trim() || !String(age ?? "").trim() || !background?.trim()) {
      return res.status(400).json({ message: "Tous les champs sont obligatoires." });
    }
    const discordId = req.session.user?.id || null;
    db.prepare(`INSERT INTO applications (discord_id, discord_tag, character_name, rp_type, age, background) VALUES (?, ?, ?, ?, ?, ?)`)
      .run(discordId, discord_tag, character_name, rp_type, Number(age), background);
    res.json({ message: "Candidature envoyée avec succès !" });
  } catch (e) {
    console.error(e);
    res.status(500).json({ message: "Erreur serveur." });
  }
});

app.get("/api/admin/applications", requireAdminSession, (req, res) => {
  try {
    const { status } = req.query || {};
    let rows;
    if (status && ["pending", "approved", "refused"].includes(status)) {
      rows = db.prepare("SELECT * FROM applications WHERE status=? ORDER BY created_at DESC").all(status);
    } else {
      rows = db.prepare("SELECT * FROM applications ORDER BY created_at DESC").all();
    }
    res.json(rows);
  } catch (e) { console.error(e); res.status(500).json({ error:"Erreur serveur" }); }
});

async function addRole(userId, roleId) {
  if (!process.env.DISCORD_BOT_TOKEN || !process.env.DISCORD_GUILD_ID || !roleId) return;
  try {
    const url = `https://discord.com/api/guilds/${process.env.DISCORD_GUILD_ID}/members/${userId}/roles/${roleId}`;
    await axios.put(url, {}, { headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } });
  } catch (e) { console.warn("addRole failed:", e?.response?.status, e?.response?.data); }
}
async function removeRole(userId, roleId) {
  if (!process.env.DISCORD_BOT_TOKEN || !process.env.DISCORD_GUILD_ID || !roleId) return;
  try {
    const url = `https://discord.com/api/guilds/${process.env.DISCORD_GUILD_ID}/members/${userId}/roles/${roleId}`;
    await axios.delete(url, { headers: { Authorization: `Bot ${process.env.DISCORD_BOT_TOKEN}` } });
  } catch (e) { console.warn("removeRole failed:", e?.response?.status, e?.response?.data); }
}

app.post("/api/admin/decide", requireAdminSession, async (req, res) => {
  const { id, decision } = req.body || {};
  if (!id || !["approved", "refused"].includes(decision)) return res.status(400).json({ error: "Paramètres invalides" });
  const decidedBy = req.session.admin.username;
  try {
    const row = db.prepare("SELECT * FROM applications WHERE id=?").get(Number(id));
    if (!row) return res.status(404).json({ error: "Candidature introuvable" });
    db.prepare("UPDATE applications SET status=?, decided_by=?, decided_at=CURRENT_TIMESTAMP WHERE id=?")
      .run(decision, decidedBy, Number(id));
    const userId = row.discord_id;
    if (userId) {
      const APPROVED = process.env.DISCORD_APPROVED_ROLE_ID;
      const REFUSED = process.env.DISCORD_REFUSED_ROLE_ID;
      if (decision === "approved") { await addRole(userId, APPROVED); await removeRole(userId, REFUSED); }
      else { await addRole(userId, REFUSED); await removeRole(userId, APPROVED); }
    }
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: "Erreur serveur" }); }
});

app.delete("/api/admin/applications/:id", requireAdminSession, (req, res) => {
  try {
    db.prepare("DELETE FROM applications WHERE id=?").run(Number(req.params.id));
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: "Erreur serveur" }); }
});

app.get("/", (_req, res) => {
  res.sendFile(path.join(__dirname, "main", "index.html"));
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`✅ http://localhost:${PORT}`));
