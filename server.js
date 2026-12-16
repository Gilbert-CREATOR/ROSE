const express = require("express");
const { Pool } = require("pg");
const crypto = require("crypto");
const path = require("path");

const INICIO = 0, FIN = 1440, DURACION = 30; // minutos del día; cada cita bloquea 30 min
const TZ = "America/Santo_Domingo";
const OCASIONES = ["Maquillaje social", "Novia", "Quinceañera", "Graduación", "Prueba de maquillaje", "Otro"];
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const SECRET = process.env.TOKEN_SECRET || crypto.createHash("sha256").update("rm:" + ADMIN_PASSWORD).digest("hex");

const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "10kb" }));

const fechaRD = (d = new Date()) => d.toLocaleDateString("en-CA", { timeZone: TZ });
const minutosRD = () => {
  const [h, m] = new Date().toLocaleTimeString("en-GB", { timeZone: TZ, hour12: false }).split(":");
  return +h * 60 + +m;
};

// límite simple de intentos por IP
const intentos = new Map();
function limite(clave, max, ventanaMs) {
  const ahora = Date.now();
  const lista = (intentos.get(clave) || []).filter(t => ahora - t < ventanaMs);
  lista.push(ahora);
  intentos.set(clave, lista);
  return lista.length > max;
}

// token de administradora
const firmar = p => crypto.createHmac("sha256", SECRET).update(p).digest("base64url");
function crearToken() {
  const p = Buffer.from(JSON.stringify({ exp: Date.now() + 12 * 3600e3 })).toString("base64url");
  return p + "." + firmar(p);
}
function tokenValido(t) {
  const [p, s] = (t || "").split(".");
  if (!p || !s) return false;
  const esperado = firmar(p);
  if (s.length !== esperado.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(esperado))) return false;
  try { return JSON.parse(Buffer.from(p, "base64url").toString()).exp > Date.now(); } catch { return false; }
}
function soloAdmin(req, res, next) {
  const t = (req.headers.authorization || "").replace("Bearer ", "");
  if (!ADMIN_PASSWORD || !tokenValido(t)) return res.status(401).json({ error: "Sesión vencida" });
  next();
}

// ¿hay otra cita activa a menos de DURACION minutos?
async function choca(cl, fecha, minutos, excluir) {
  const { rows } = await cl.query(
    "SELECT 1 FROM citas WHERE fecha=$1 AND estado<>'cancelada' AND id<>$2 AND abs(minutos-$3) < $4 LIMIT 1",
    [fecha, excluir, minutos, DURACION]);
  return rows.length > 0;
}

// ---- público ----
app.get("/api/ocupadas", async (req, res) => {
  try {
    const { rows } = await pool.query(
      "SELECT fecha::text AS fecha, minutos FROM citas WHERE estado <> 'cancelada' AND fecha >= $1", [fechaRD()]);
    const out = {};
    rows.forEach(r => (out[r.fecha] = out[r.fecha] || []).push(r.minutos));
    res.set("Cache-Control", "no-store").json(out);
  } catch (e) { console.error(e); res.status(500).json({ error: "Error del servidor" }); }
});

app.post("/api/citas", async (req, res) => {
  try {
    if (limite("c:" + req.ip, 8, 3600e3)) return res.status(429).json({ error: "Demasiados intentos. Intenta más tarde." });
    const b = req.body || {};
    const nombre = String(b.nombre || "").trim().slice(0, 60);
    const telefono = String(b.telefono || "").replace(/\D/g, "");
    const fecha = String(b.fecha || "");
    const minutos = Number(b.minutos);
    if (nombre.length < 2) return res.status(400).json({ error: "Escribe tu nombre." });
    if (telefono.length < 7 || telefono.length > 15) return res.status(400).json({ error: "Revisa tu número de teléfono." });
    if (!OCASIONES.includes(b.ocasion)) return res.status(400).json({ error: "Elige una ocasión." });
    if (!/^\d{4}-\d{2}-\d{2}$/.test(fecha) || fecha < fechaRD()) return res.status(400).json({ error: "Fecha no válida." });
    if (new Date(fecha + "T12:00:00Z").getUTCDay() === 0) return res.status(400).json({ error: "No atendemos los domingos." });
    if (!Number.isInteger(minutos) || minutos < INICIO || minutos >= FIN) return res.status(400).json({ error: "Hora no válida." });
    if (fecha === fechaRD() && minutos <= minutosRD()) return res.status(400).json({ error: "Esa hora ya pasó." });

    const { rows: [{ n }] } = await pool.query(
      "SELECT count(*)::int AS n FROM citas WHERE telefono=$1 AND estado='pendiente' AND fecha >= $2", [telefono, fechaRD()]);
    if (n >= 2) return res.status(429).json({ error: "Ya tienes citas pendientes. Espera su confirmación por WhatsApp." });

    const cl = await pool.connect();
    try {
      await cl.query("BEGIN");
      await cl.query("SELECT pg_advisory_xact_lock(7001)");
      if (await choca(cl, fecha, minutos, 0)) {
        await cl.query("ROLLBACK");
        return res.status(409).json({ error: "Esa hora acaba de ser ocupada. Elige otra." });
      }
      const { rows: [c] } = await cl.query(
        "INSERT INTO citas (fecha, minutos, nombre, telefono, ocasion) VALUES ($1,$2,$3,$4,$5) RETURNING id",
        [fecha, minutos, nombre, telefono, b.ocasion]);
      await cl.query("COMMIT");
      res.json({ ok: true, id: c.id });
    } catch (e) { await cl.query("ROLLBACK").catch(() => {}); throw e; }
    finally { cl.release(); }
  } catch (e) {
    if (e.code === "23505") return res.status(409).json({ error: "Esa hora acaba de ser ocupada. Elige otra." });
    console.error(e); res.status(500).json({ error: "Error del servidor" });
  }
});

// ---- administradora ----
app.post("/api/admin/login", (req, res) => {
  if (limite("l:" + req.ip, 8, 15 * 60e3)) return res.status(429).json({ error: "Demasiados intentos. Espera unos minutos." });
  const a = Buffer.from(String((req.body || {}).password || ""));
  const b = Buffer.from(ADMIN_PASSWORD);
  const ok = ADMIN_PASSWORD && a.length === b.length && crypto.timingSafeEqual(a, b);
  if (!ok) return res.status(401).json({ error: "Contraseña incorrecta" });
  res.json({ token: crearToken() });
});

app.get("/api/admin/citas", soloAdmin, async (req, res) => {
  try {
    const desde = fechaRD(new Date(Date.now() - 7 * 864e5));
    const { rows } = await pool.query(
      "SELECT id, fecha::text AS fecha, minutos, nombre, telefono, ocasion, estado, creado FROM citas WHERE fecha >= $1 ORDER BY fecha, minutos", [desde]);
    res.set("Cache-Control", "no-store").json(rows);
  } catch (e) { console.error(e); res.status(500).json({ error: "Error del servidor" }); }
});

app.patch("/api/admin/citas/:id", soloAdmin, async (req, res) => {
  try {
    const estado = (req.body || {}).estado;
    if (!["pendiente", "confirmada", "cancelada"].includes(estado)) return res.status(400).json({ error: "Estado no válido" });
    if (estado !== "cancelada") {
      const { rows: [c] } = await pool.query("SELECT fecha::text AS fecha, minutos FROM citas WHERE id=$1", [+req.params.id]);
      if (!c) return res.status(404).json({ error: "No existe" });
      if (await choca(pool, c.fecha, c.minutos, +req.params.id)) return res.status(409).json({ error: "Esa hora ya la tomó otra cita." });
    }
    const { rows } = await pool.query("UPDATE citas SET estado=$1 WHERE id=$2 RETURNING id", [estado, +req.params.id]);
    if (!rows.length) return res.status(404).json({ error: "No existe" });
    res.json({ ok: true });
  } catch (e) {
    if (e.code === "23505") return res.status(409).json({ error: "Esa hora ya la tomó otra cita." });
    console.error(e); res.status(500).json({ error: "Error del servidor" });
  }
});

app.use(express.static(path.join(__dirname, "public")));
app.get("/admin", (req, res) => res.sendFile(path.join(__dirname, "public", "admin.html")));

async function iniciar() {
  await pool.query(`CREATE TABLE IF NOT EXISTS citas (
    id SERIAL PRIMARY KEY,
    fecha DATE NOT NULL,
    minutos INT NOT NULL,
    nombre TEXT NOT NULL,
    telefono TEXT NOT NULL,
    ocasion TEXT NOT NULL,
    estado TEXT NOT NULL DEFAULT 'pendiente',
    creado TIMESTAMPTZ NOT NULL DEFAULT now())`);
  await pool.query("CREATE UNIQUE INDEX IF NOT EXISTS citas_hora_unica ON citas (fecha, minutos) WHERE estado <> 'cancelada'");
  app.listen(process.env.PORT || 3000, () => console.log("Listo"));
}
iniciar().catch(e => { console.error("No se pudo conectar a la base de datos:", e.message); process.exit(1); });
