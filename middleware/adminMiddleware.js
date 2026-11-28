const auth = require("../config/firebase");
const Audit = require("../models/AuditSchema");
const SecurityIncident = require("../models/SecurityIncidentSchema");
const esProduccion = (process.env.NODE_ENV === 'production');

// ═══════════════════════════════════════════════════════════════════════════════
//  ZONA ADMIN — bloqueo temporal de IP y strikes por usuario
// ═══════════════════════════════════════════════════════════════════════════════
// - Sin sesión válida (sin cookie o token falso/vencido): suma un strike a la IP.
//   10 strikes en 1 hora → esa IP queda bloqueada para la zona admin por 1 hora.
// - Logueado pero NO admin llamando a la API de admin (eso solo pasa con Postman
//   o Burp: la UI nunca lo hace): strike al usuario. 3 en 24 h → ban de la cuenta.
// - Un admin válido nunca queda bloqueado por IP: si comparte IP con un atacante
//   (wifi público, datos móviles), igual entra.
// Todo se guarda en la colección de auditoría (Audit), no hay modelos nuevos.
const MAX_IP_STRIKES   = 10;
const IP_WINDOW_MS     = 60 * 60 * 1000;      // los strikes se cuentan en 1 hora
const IP_BLOCK_MS      = 60 * 60 * 1000;      // y bloquean durante 1 hora
const MAX_USER_STRIKES = 3;
const USER_WINDOW_MS   = 24 * 60 * 60 * 1000;

// Misma regla que authRouter: cf-connecting-ip solo detrás de Cloudflare
const TRUST_CF = String(process.env.BEHIND_CLOUDFLARE || "").trim() === "true";
const getClientIp = (req) => {
    const cfIp = TRUST_CF ? req.headers["cf-connecting-ip"] : null;
    return String(cfIp || req.ip || "unknown");
};

const str = (v, max = 300) => (v == null ? null : String(v).slice(0, max));

// Suma un strike de forma atómica. Si el último fue hace más que la ventana,
// primero se pone en cero. Cada $inc es atómico: 100 pedidos en paralelo suman 100.
async function addStrike(filter, windowMs, extra) {
    const now = new Date();
    await Audit.updateOne(
        { ...filter, lastAttemptAt: { $lt: new Date(now.getTime() - windowMs) } },
        { $set: { attempts: 0 } }
    );
    return Audit.findOneAndUpdate(
        filter,
        { $inc: { attempts: 1 }, $set: { lastAttemptAt: now, ...extra } },
        { upsert: true, returnDocument: "after" }
    );
}

// Minutos de bloqueo que le quedan a esta IP (0 = no está bloqueada)
async function ipBlockMinutesLeft(ip) {
    const doc = await Audit.findOne({ event: "intrusion-ip", ip }).lean();
    if (!doc || (doc.attempts || 0) < MAX_IP_STRIKES || !doc.lastAttemptAt) return 0;
    const left = IP_BLOCK_MS - (Date.now() - new Date(doc.lastAttemptAt).getTime());
    return left > 0 ? Math.ceil(left / 60000) : 0;
}

async function strikeIp(req, reason) {
    const ip = getClientIp(req);
    try {
        const doc = await addStrike({ event: "intrusion-ip", ip }, IP_WINDOW_MS, {
            userAgent: str(req.headers["user-agent"], 500),
            country: str(req.headers["cf-ipcountry"], 10),
            metadata: { reason, endpoint: str(req.originalUrl, 200), path: str(req.body?.path, 200) },
        });
        if (doc.attempts === MAX_IP_STRIKES) {
            console.warn(`🚫 IP_BLOCKED // ip=${ip} por ${IP_BLOCK_MS / 60000} min (${reason})`);
        }
        return doc.attempts;
    } catch (err) {
        console.error(esProduccion ? "Error registering IP strike 🔴" : `Error registering IP strike 🔴 ${err}`);
        return 0;
    }
}

const blockedResponse = (res, minutes) => {
    res.set("Retry-After", String(minutes * 60));
    return res.status(403).json({ code: "IP_BLOCKED", retryAfterMinutes: minutes });
};

// Usuario no admin con token válido llamando a la API de admin
async function strikeUser(req, decoded) {
    try {
        const doc = await addStrike({ event: "intrusion-user", uid: decoded.uid }, USER_WINDOW_MS, {
            email: decoded.email || null,
            ip: getClientIp(req),
            userAgent: str(req.headers["user-agent"], 500),
            metadata: { endpoint: str(req.originalUrl, 200), method: req.method },
        });
        if (doc.attempts < MAX_USER_STRIKES) return;

        // ── 3 strikes: ban (merge de claims) + sesiones revocadas + incidente ──
        let actionTaken = "banned";
        let actionError = null;
        let userRecord = null;
        try {
            userRecord = await auth.getUser(decoded.uid);
            const claims = userRecord.customClaims || {};
            if (claims.admin === true) {
                actionTaken = "skipped-admin"; // nunca se autobanea un admin
            } else if (claims.banned === true) {
                actionTaken = "already-banned";
                await auth.revokeRefreshTokens(decoded.uid);
            } else {
                await auth.setCustomUserClaims(decoded.uid, {
                    ...claims,
                    banned: true,
                    bannedAt: Date.now(),
                    bannedReason: "Repeated calls to admin API without permission",
                });
                await auth.revokeRefreshTokens(decoded.uid);
            }
        } catch (err) {
            actionTaken = "ban-failed";
            actionError = str(err?.message, 500);
        }

        await SecurityIncident.create({
            type: "unauthorized-admin-access",
            zone: "admin",
            uid: decoded.uid,
            email: decoded.email || userRecord?.email || null,
            emailVerified: userRecord?.emailVerified ?? decoded.email_verified ?? null,
            ip: getClientIp(req),
            ipChain: str(req.headers["x-forwarded-for"]),
            country: str(req.headers["cf-ipcountry"], 10),
            userAgent: str(req.headers["user-agent"], 500),
            origin: str(req.headers["origin"], 200),
            method: req.method,
            endpoint: str(req.originalUrl, 200),
            tokenClaims: { admin: decoded.admin === true, banned: decoded.banned === true },
            signInProvider: str(decoded.firebase?.sign_in_provider, 50),
            tokenIssuedAt: decoded.iat ? new Date(decoded.iat * 1000) : null,
            actionTaken,
            actionError,
        }).catch((err) => console.error(esProduccion ? "SECURITY_INCIDENT save failed 🔴" : `SECURITY_INCIDENT save failed 🔴 ${err}`));

        console.warn(`🚨 ADMIN_API_ABUSE // uid=${decoded.uid} email=${decoded.email} ip=${getClientIp(req)} action=${actionTaken}`);
    } catch (err) {
        console.error(esProduccion ? "Error registering user strike 🔴" : `Error registering user strike 🔴 ${err}`);
    }
}

// Verifica la cookie. Devuelve { decoded } o { revoked } o { invalid }
async function readSession(req) {
    // Solo cookie httpOnly: el token nunca lo puede leer el JS del navegador
    const token = req.cookies?.idToken;
    if (!token) return { invalid: "no-session" };
    try {
        // checkRevoked = true → si se revocaron las sesiones (ban, cambio de
        // rol), el token viejo deja de servir al instante
        return { decoded: await auth.verifyIdToken(token, true) };
    } catch (error) {
        if (error?.code === "auth/id-token-revoked") return { revoked: true };
        console.error(esProduccion ? `Unauthorized! 🔴` : `Unauthorized! 🔴 ${error}`);
        return { invalid: "invalid-token" };
    }
}

// ─── Middleware de la API de admin (ban, unban, y toda ruta solo-admin) ──────
const adminMiddleware = async (req, res, next) => {
    const session = await readSession(req);

    // Admin válido: pasa siempre, aunque su IP esté bloqueada
    if (session.decoded?.admin === true && session.decoded.banned !== true) {
        req.user = session.decoded;
        return next();
    }

    const minutes = await ipBlockMinutesLeft(getClientIp(req));
    if (minutes > 0) return blockedResponse(res, minutes);

    if (session.revoked) {
        // Sesión revocada (por un ban o un cambio de rol): no es un ataque
        return res.status(401).json({ code: "auth/session-revoked", message: "Session revoked" });
    }
    if (session.invalid) {
        await strikeIp(req, session.invalid);
        return res.status(401).json({ message: "Unauthorized" });
    }

    const decoded = session.decoded;
    if (decoded.banned === true) {
        return res.status(403).json({ code: "USER_BANNED", message: "User is banned" });
    }

    // Logueado pero no admin, llamando directo a la API de admin
    console.warn(`ADMIN_ACCESS_DENIED 🔴 uid=${decoded.uid} ${req.method} ${req.originalUrl}`);
    await strikeIp(req, "non-admin-token");
    await strikeUser(req, decoded);
    return res.status(403).json({ message: "ACCESS_DENIED: ADMIN_ONLY_ZONE 🔴" });
};

// ─── Entrada al panel: la usa POST /security/verify-admin-access ────────────
// Aplica las mismas reglas que authMiddleware (baneado, email sin verificar) y
// deja pasar a verifyZoneAccess, que es quien decide y banea si rompió el
// PrivateRoute. Sin sesión válida → strike a la IP.
adminMiddleware.zoneEntry = async (req, res, next) => {
    const session = await readSession(req);

    if (session.decoded?.admin === true && session.decoded.banned !== true) {
        req.user = session.decoded;
        return next();
    }

    // Con sesión válida NO se mira el bloqueo de IP: el dueño de un restaurante
    // comparte la IP del wifi del local con clientes y empleados, y un tercero
    // no puede dejarlo afuera de su panel. Si la sesión es de alguien sin
    // permiso, verifyZoneAccess lo registra y lo banea igual.
    if (session.decoded) {
        const decoded = session.decoded;
        if (decoded.banned === true) {
            return res.status(403).json({ code: "USER_BANNED", message: "User is banned" });
        }
        if (decoded.email_verified !== true) {
            return res.status(403).json({ code: "auth/email-not-verified", message: "Email not verified" });
        }
        req.user = decoded;
        return next();
    }

    // Sin sesión válida: el bloqueo de IP sí aplica
    const minutes = await ipBlockMinutesLeft(getClientIp(req));
    if (minutes > 0) return blockedResponse(res, minutes);

    if (session.revoked) {
        return res.status(401).json({ code: "auth/session-revoked", message: "Session revoked" });
    }
    await strikeIp(req, session.invalid || "no-session");
    return res.status(401).json({ message: "Unauthorized" });
};

// ─── Visita a /superadmin o /admin sin sesión: la llama el PrivateRoute ──────
// No lee la cookie a propósito: solo cuenta la visita de esa IP. Así un usuario
// con sesión que todavía no cargó nunca dispara un ban desde acá.
adminMiddleware.zoneVisit = async (req, res) => {
    const ip = getClientIp(req);
    const minutes = await ipBlockMinutesLeft(ip);
    if (minutes > 0) return blockedResponse(res, minutes);

    const attempts = await strikeIp(req, "admin-visit-without-session");
    if (attempts >= MAX_IP_STRIKES) return blockedResponse(res, IP_BLOCK_MS / 60000);
    return res.status(401).json({ message: "Unauthorized" });
};

module.exports = adminMiddleware;