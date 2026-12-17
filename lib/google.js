// Conexión con Google (Drive + Calendar) por usuario de Firebase.
// El refresh token de Google se guarda cifrado (AES-256-GCM) en Mongo y atado al uid:
// aunque alguien lea la base, no puede usarlo ni moverlo a otra cuenta.
const crypto = require("crypto");
const mongoose = require("mongoose");
const { google } = require("googleapis");
// Solo el DUEÑO del restaurante (rol "admin" del token firmado), igual que el
// PrivateRoute role="admin" y la zona "sistema" de authRouter (verify-sistema-access).
// verifyToken valida la cookie con checkRevoked y requireRole corta al resto.
const verifyToken = require("../middleware/authMiddleware");
const adminMiddleware = [verifyToken, verifyToken.requireRole("admin")];

const isProd = process.env.NODE_ENV === "production";

function required(name) {
  const value = process.env[name];
  if (!value || !value.trim()) {
    console.error(`Falta la variable de entorno ${name}`);
    process.exit(1);
  }
  return value.trim();
}

const cleanOrigin = (value) =>
  String(value || "").trim().replace(/^(["'])(.*)\1$/, "$2").trim().replace(/\/+$/, "");
const isOrigin = (o) => /^https?:\/\/[^/\s]+$/.test(o);

// Mismos orígenes que tu CORS: FRONT_END (+ www) y, fuera de producción, LOCAL_HOST.
const front = cleanOrigin(required("FRONT_END"));
const frontOrigins = [
  front,
  cleanOrigin(process.env.FRONT_END_WWW),
  isProd ? "" : cleanOrigin(process.env.LOCAL_HOST),
].filter(isOrigin);
// A dónde vuelve el usuario después de conectar Google
const returnOrigin = !isProd && isOrigin(cleanOrigin(process.env.LOCAL_HOST)) ? cleanOrigin(process.env.LOCAL_HOST) : front;

const config = {
  clientId: required("GOOGLE_CLIENT_ID"),
  clientSecret: required("GOOGLE_CLIENT_SECRET"),
  redirectUri: required("GOOGLE_REDIRECT_URI"),
  frontOrigins: [...new Set(frontOrigins)],
  returnOrigin,
  returnPath: /^\/(?!\/)[\w\-/]*$/.test(process.env.GOOGLE_RETURN_PATH || "") ? process.env.GOOGLE_RETURN_PATH : "/sistema",
  behindCloudflare: process.env.BEHIND_CLOUDFLARE === "true",
};

const secret = Buffer.from(required("GOOGLE_TOKEN_KEY"), "base64");
if (secret.length < 32) {
  console.error("GOOGLE_TOKEN_KEY tiene que ser de 32 bytes en base64 (openssl rand -base64 32)");
  process.exit(1);
}
const KEY = Buffer.from(crypto.hkdfSync("sha256", secret, Buffer.alloc(0), "dds-google-v1", 32));

const SCOPES = [
  "openid",
  "email",
  "https://www.googleapis.com/auth/drive",
  "https://www.googleapis.com/auth/calendar.readonly",
];
const REQUIRED_SCOPES = SCOPES.slice(2);

const OAUTH_COOKIE = isProd ? "__Host-dds_gauth" : "dds_gauth";
const cookieBase = { httpOnly: true, secure: isProd, sameSite: "lax", path: "/" };

// ── Cifrado ── el AAD (uid o "oauth") impide reusar un valor cifrado en otro contexto.
function seal(payload, aad) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", KEY, iv);
  cipher.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([cipher.update(JSON.stringify(payload), "utf8"), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), ct]).toString("base64url");
}

function unseal(token, aad) {
  if (typeof token !== "string" || token.length < 40 || token.length > 8192) return null;
  try {
    const raw = Buffer.from(token, "base64url");
    const decipher = crypto.createDecipheriv("aes-256-gcm", KEY, raw.subarray(0, 12));
    decipher.setAAD(Buffer.from(aad));
    decipher.setAuthTag(raw.subarray(12, 28));
    const data = JSON.parse(Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString("utf8"));
    if (data && typeof data.exp === "number" && data.exp < Date.now()) return null;
    return data;
  } catch {
    return null;
  }
}

// ── Modelo ── una conexión de Google por usuario.
const GoogleLink =
  mongoose.models.GoogleLink ||
  mongoose.model(
    "GoogleLink",
    new mongoose.Schema(
      {
        uid: { type: String, required: true, unique: true, index: true },
        email: { type: String, default: "" },
        token: { type: String, required: true },
        scopes: { type: [String], default: [] },
      },
      { timestamps: true }
    )
  );

const newClient = () => new google.auth.OAuth2(config.clientId, config.clientSecret, config.redirectUri);

// Cache en memoria del access token (dura 1 h) para no refrescar en cada pedido.
const tokenCache = new Map();
const cacheKey = (rt) => crypto.createHash("sha256").update(rt).digest("hex");

function clientFor(refreshToken) {
  const key = cacheKey(refreshToken);
  const client = newClient();
  const cached = tokenCache.get(key);
  const fresh = cached && cached.expiry_date > Date.now() + 60_000 ? cached : {};
  client.setCredentials({ refresh_token: refreshToken, ...fresh });
  client.on("tokens", (t) => {
    if (!t.access_token) return;
    if (tokenCache.size > 500) tokenCache.clear();
    tokenCache.set(key, { access_token: t.access_token, expiry_date: t.expiry_date });
  });
  return client;
}

async function saveLink(uid, email, refreshToken, scopes) {
  await GoogleLink.updateOne(
    { uid: String(uid) },
    { $set: { email: String(email || "").slice(0, 200), token: seal({ rt: refreshToken }, String(uid)), scopes } },
    { upsert: true }
  );
}

async function readRefreshToken(uid) {
  const link = await GoogleLink.findOne({ uid: String(uid) }).lean();
  if (!link) return null;
  const data = unseal(link.token, String(uid));
  return data && typeof data.rt === "string" ? { rt: data.rt, email: link.email } : null;
}

async function removeLink(uid) {
  const found = await readRefreshToken(uid).catch(() => null);
  await GoogleLink.deleteOne({ uid: String(uid) });
  if (found) {
    tokenCache.delete(cacheKey(found.rt));
    await newClient().revokeToken(found.rt).catch(() => {});
  }
}

// Carga el cliente de Google del usuario logueado.
async function loadGoogle(req, res, next) {
  const uid = req.user?.uid;
  if (typeof uid !== "string" || !uid) return res.status(401).json({ code: "auth/required" });
  try {
    const found = await readRefreshToken(uid);
    if (!found) return res.status(409).json({ code: "google/not-connected" });
    req.google = clientFor(found.rt);
    req.googleEmail = found.email;
    next();
  } catch (err) {
    console.error("Google link:", String(err?.message || err).slice(0, 200));
    res.status(500).json({ code: "server/error" });
  }
}

const requireGoogle = [adminMiddleware, loadGoogle];

// Anti-CSRF: todo lo que modifica exige Origin propio y JSON.
function checkOrigin(req, res, next) {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
  const origin = req.get("origin");
  if (!origin || !config.frontOrigins.includes(origin) || req.get("sec-fetch-site") === "cross-site") {
    return res.status(403).json({ code: "csrf/origin" });
  }
  if (!req.is("application/json")) return res.status(415).json({ code: "request/json-required" });
  next();
}

function clientIp(req) {
  if (config.behindCloudflare) return req.get("cf-connecting-ip") || req.ip || "0.0.0.0";
  return req.ip || "0.0.0.0";
}

// Nunca loguear el error completo de gaxios: err.config trae el header Authorization (Bearer).
function sendGoogleError(res, err, context = "Google API", req = null) {
  const status = Number(err?.status || err?.code || err?.response?.status) || 0;
  const reason = err?.response?.data?.error || err?.message || "";
  console.error(`${context}:`, status || "-", String(reason).slice(0, 200));
  // Token revocado o vencido en Google: se borra la conexión y el usuario reconecta.
  // 409 y no 401, para no disparar el cierre de sesión de Firebase en tu front.
  if (reason === "invalid_grant" || status === 401) {
    if (req?.user?.uid) GoogleLink.deleteOne({ uid: String(req.user.uid) }).catch(() => {});
    return res.status(409).json({ code: "google/not-connected" });
  }
  if (status === 404) return res.status(404).json({ code: "drive/not-found" });
  if (status === 403) return res.status(403).json({ code: "google/forbidden" });
  if (status === 429) return res.status(429).json({ code: "google/rate-limit" });
  if (status === 400) return res.status(400).json({ code: "google/bad-request" });
  return res.status(502).json({ code: "google/unavailable" });
}

module.exports = {
  config,
  SCOPES,
  REQUIRED_SCOPES,
  OAUTH_COOKIE,
  cookieBase,
  seal,
  unseal,
  newClient,
  saveLink,
  readRefreshToken,
  removeLink,
  adminMiddleware,
  requireGoogle,
  checkOrigin,
  clientIp,
  sendGoogleError,
};