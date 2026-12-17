// Express y Router
const express = require("express")
const authRouter = express.Router()
// Firebase
const auth = require("../config/firebase")
// Models
const Audit = require("../models/AuditSchema")
const SecurityIncident = require("../models/SecurityIncidentSchema")
const { LegalConsent, LEGAL_DOCUMENTS } = require("../models/LegalConsentSchema")
// Middlewares
const loginLimiter = require("../middleware/rateLimitMiddleware")
const checkBanned = require("../middleware/checkBanned")
const verifyToken = require("../middleware/authMiddleware")
const adminMiddleware = require("../middleware/adminMiddleware")
const requireFreshAdmin = require("../middleware/requireFreshAdmin")
const { requireSignature } = require("../middleware/requireSignature")

// Axios
const axios = require("axios")
// Clave de firma del admin (mismo hash scrypt + pepper que el panel)
const { verifyAccessPin } = require("../utils/signPin")
// Mails de verificación y reset: link de Firebase enviado por SMTP con la plantilla de DeepDev
const { sendVerificationEmail, sendPasswordResetEmail, sendSuperadminLoginAlert, isFirebaseLimit, pickLanguage } = require("./contactRouter")

const esProduccion = (process.env.NODE_ENV === 'production');

// ─── Bloqueo temporal por intentos fallidos ───────────────────────────────────
// Todo se cuenta en el servidor, por email normalizado, y son 15 minutos de
// bloqueo, sin ban. El intento se RESERVA antes de preguntarle a Firebase:
// así 100 pedidos en paralelo no pueden probar más de 5 contraseñas.
// Se cuenta exista o no la cuenta, para que el bloqueo no delate nada.
const MAX_FAILED_ATTEMPTS = 5;
const LOCK_MINUTES        = 15;
const LOCK_MS             = LOCK_MINUTES * 60 * 1000;

// ─── Clave de firma en el login del admin (segundo factor) ───────────────────
// Se pide recién DESPUÉS de una contraseña correcta: así el servidor nunca le
// dice a alguien que no la sabe si una cuenta es admin.
// Los fallos se cuentan por email y aparte de la firma del panel (AdminSignGuard),
// para que nadie pueda bloquear las firmas del panel desde la página pública.
const MAX_PIN_ATTEMPTS = 5;
const PIN_LOCK_MINUTES = 15;
const PIN_LOCK_MS      = PIN_LOCK_MINUTES * 60 * 1000;

// Timeout de la llamada a Firebase: si tarda, no se acumulan pedidos colgados
const FIREBASE_TIMEOUT_MS = 10_000;

// ─── Cookie de sesión ─────────────────────────────────────────────────────────
const COOKIE_BASE = esProduccion
    ? { httpOnly: true, sameSite: "lax",  secure: true, domain: process.env.COOKIE_DOMAIN, path: "/" }
    : { httpOnly: true, sameSite: "none", secure: true, path: "/" };

// ─── Helpers ──────────────────────────────────────────────────────────────────
// IP real del cliente. cf-connecting-ip y x-forwarded-for los puede inventar
// cualquiera: solo se cree en Cloudflare si el back está detrás de su proxy.
// Si no, req.ip (con trust proxy 1, Render ya deja la IP real ahí).
const TRUST_CF = String(process.env.BEHIND_CLOUDFLARE || "").trim() === "true";
const getClientIp = (req) => {
    const cfIp = TRUST_CF ? req.headers["cf-connecting-ip"] : null;
    if (cfIp) return String(cfIp);
    return req.ip || null;
};

// Contraseña: misma regla en el registro y al cambiarla (10+, mayúscula, número y símbolo)
const PASSWORD_RE = /^(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{10,}$/;

// Cuenta de DeepDev (superadmin o la claim admin de makeAdmin.js)
const isPrivileged = (claims) => claims?.admin === true || claims?.role === "superadmin";

const normalizeEmail = (value) =>
    typeof value === "string" ? value.trim().toLowerCase() : "";

const isValidEmail = (email) =>
    !!email && email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);

// Objeto de usuario propio — nunca mandar el token decodificado entero
// El rol y el restaurante salen del token firmado (el front los usa solo para
// la UX: cada endpoint vuelve a verificarlos con requireRole / requireBranch).
const toUserPayload = (decoded) => ({
    uid:           decoded.uid,
    email:         decoded.email || null,
    emailVerified: decoded.email_verified === true,
    admin:         decoded.admin === true,
    role:          verifyToken.roleOf(decoded),
    tenantId:      verifyToken.tenantOf(decoded).tenantId,
    branchIds:     verifyToken.tenantOf(decoded).branchIds,
});

// Respuesta única de credenciales incorrectas: igual exista o no la cuenta,
// sin contadores ("te quedan X"), que también delatarían qué mails existen.
const invalidCredential = (res) => res.status(401).json({ code: "auth/invalid-credential" });

// Corre una tarea (mandar un mail) sin que la respuesta la espere: el tiempo de
// respuesta no tiene que cambiar según exista o no la cuenta.
const inBackground = (task, context) => {
    Promise.resolve()
        .then(task)
        .catch((error) => {
            if (isFirebaseLimit(error)) return;
            console.error(`❌ [${context}]`, error?.code, error?.responseCode, error?.message);
        });
};

// ── Reserva atómica de un intento (login y clave del admin) ──────────────────
// 1) el documento existe siempre · 2) si pasó la ventana, vuelve a cero ·
// 3) suma 1 SOLO si todavía no llegó al máximo. Si no pudo sumar, está
// bloqueado: los intentos bloqueados no corren la fecha, así que se libera
// solo a los 15 minutos del último intento contado.
async function reserveAttempt(event, email, max, windowMs, req) {
    const now = new Date();
    await Audit.updateOne(
        { event, email },
        { $setOnInsert: { event, email, attempts: 0, lastAttemptAt: null } },
        { upsert: true }
    );
    await Audit.updateOne(
        { event, email, attempts: { $gt: 0 }, lastAttemptAt: { $lt: new Date(now.getTime() - windowMs) } },
        { $set: { attempts: 0 } }
    );
    const doc = await Audit.findOneAndUpdate(
        { event, email, attempts: { $lt: max } },
        {
            $inc: { attempts: 1 },
            $set: { lastAttemptAt: now, ip: getClientIp(req), userAgent: String(req.headers["user-agent"] || "").slice(0, 500) },
        },
        { returnDocument: "after" }
    );
    if (doc) return { ok: true, attempts: doc.attempts };

    const current = await Audit.findOne({ event, email }).lean();
    const last = current?.lastAttemptAt ? new Date(current.lastAttemptAt).getTime() : now.getTime();
    const left = windowMs - (now.getTime() - last);
    return { ok: false, retryAfterMinutes: Math.max(1, Math.ceil(left / 60000)) };
}

async function resetAttempts(event, email) {
    await Audit.updateOne({ event, email }, { $set: { attempts: 0, lastAttemptAt: null } });
}

// Minutos de bloqueo de la clave del admin (solo lectura, para avisar antes de pedirla)
async function pinLockMinutesLeft(email) {
    const doc = await Audit.findOne({ email, event: "login-pin-failed" }).lean();
    if (!doc || (doc.attempts || 0) < MAX_PIN_ATTEMPTS || !doc.lastAttemptAt) return 0;
    const left = PIN_LOCK_MS - (Date.now() - new Date(doc.lastAttemptAt).getTime());
    return left > 0 ? Math.ceil(left / 60000) : 0;
}

// Verifica la clave de un admin (ya con la contraseña correcta).
// Devuelve null si está bien, o la respuesta de error ya enviada.
// Acá los "te quedan X intentos" no delatan nada: la contraseña ya fue correcta.
async function checkAdminPin(req, res, email, pin) {
    const lockLeft = await pinLockMinutesLeft(email);
    if (lockLeft > 0) {
        return res.status(429).json({ code: "auth/pin-locked", retryAfterMinutes: lockLeft });
    }

    // Contraseña correcta pero todavía sin clave: se le pide (no cuenta como error)
    if (pin === undefined || pin === null || pin === "") {
        return res.status(401).json({ code: "auth/pin-required" });
    }

    // Reserva ANTES de verificar (scrypt es caro y los pedidos pueden ir en paralelo)
    const slot = await reserveAttempt("login-pin-failed", email, MAX_PIN_ATTEMPTS, PIN_LOCK_MS, req);
    if (!slot.ok) {
        return res.status(429).json({ code: "auth/pin-locked", retryAfterMinutes: slot.retryAfterMinutes });
    }

    let ok = false;
    try {
        // Clave de ACCESO (distinta de la de firma de acciones)
        ok = await verifyAccessPin(typeof pin === "string" ? pin : "");
    } catch (error) {
        console.error("Clave de acceso sin configurar 🔴", error?.message);
        return res.status(500).json({ code: "auth/pin-not-configured" });
    }
    if (ok) {
        await resetAttempts("login-pin-failed", email);
        return null;
    }

    if (slot.attempts >= MAX_PIN_ATTEMPTS) {
        console.warn(`🔒 ADMIN_PIN_LOCKED // email=${email} ip=${getClientIp(req)} por ${PIN_LOCK_MINUTES} min`);
        return res.status(429).json({ code: "auth/pin-locked", retryAfterMinutes: PIN_LOCK_MINUTES });
    }
    return res.status(401).json({ code: "auth/pin-invalid", attemptsLeft: MAX_PIN_ATTEMPTS - slot.attempts });
}

// Registro con un email que ya tiene cuenta: al cliente se le responde igual
// que a un alta nueva, y al dueño real le llega un mail útil (verificación si
// todavía no verificó, restablecer contraseña si ya está verificado).
function notifyExistingAccount(email, language) {
    inBackground(async () => {
        const user = await auth.getUserByEmail(email);
        if (user.disabled || user.customClaims?.banned === true) return;
        if (isPrivileged(user.customClaims)) return; // superadmin: nunca por la web pública
        if (user.emailVerified) await sendPasswordResetEmail(email, language);
        else await sendVerificationEmail(email, language);
    }, "register-existing");
}

// ─── Cloudflare Turnstile (anti-bot del registro) ────────────────────────────
// El token lo genera el widget del formulario y se valida ACÁ contra Cloudflare
// (el front no decide nada). En producción sin TURNSTILE_SECRET el registro se
// rechaza (fail closed). En local sin la variable se deja pasar con un aviso;
// con las claves de prueba de Cloudflare se prueba el circuito completo.
const TURNSTILE_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
let turnstileWarned = false;
async function verifyTurnstile(token, req) {
    const secret = String(process.env.TURNSTILE_SECRET || "").trim();
    if (!secret) {
        if (esProduccion) {
            console.error("TURNSTILE_SECRET sin configurar: registro rechazado 🔴");
            return false;
        }
        if (!turnstileWarned) { console.warn("TURNSTILE_SECRET vacío: el registro no valida captcha (solo fuera de producción) 🟠"); turnstileWarned = true; }
        return true;
    }
    if (typeof token !== "string" || token.length < 10 || token.length > 2048) return false;
    try {
        const body = new URLSearchParams({ secret, response: token });
        const ip = getClientIp(req);
        if (ip) body.set("remoteip", ip);
        const { data } = await axios.post(TURNSTILE_URL, body.toString(), {
            headers: { "Content-Type": "application/x-www-form-urlencoded" }, timeout: 8000,
        });
        return data?.success === true;
    } catch (error) {
        // Cloudflare no respondió: no se crea la cuenta (mejor reintentar que dejar pasar bots)
        console.error("Turnstile no respondió 🔴", error?.code || error?.message);
        return false;
    }
}

// ─── POST /register ───────────────────────────────────────────────────────────
// Misma respuesta (201) exista o no la cuenta: no sirve para averiguar mails.
authRouter.post("/register", loginLimiter, async (req, res) => {
    const email    = normalizeEmail(req.body?.email)
    const password = req.body?.password
    const language = pickLanguage(req.body?.language)
    const created201 = { message: `User created successfully! 🟢` }

    try {
        if (!isValidEmail(email) || typeof password !== "string") {
            return res.status(400).json({ message: "All fields are required to create an user! 🔴" })
        }

        if (!PASSWORD_RE.test(password)) {
            return res.status(400).json({ message: "Password does not meet security requirements! 🔴" });
        }

        // Aceptación legal: tiene que ser el booleano true. El checkbox del front
        // se saltea con Postman, así que la condición la pone el servidor.
        if (req.body?.acceptedLegal !== true) {
            return res.status(400).json({ code: "auth/legal-required", message: "Legal documents must be accepted! 🔴" });
        }

        // Captcha: antes de tocar Firebase (un bot no llega a crear cuentas ni a mandar mails)
        if (!(await verifyTurnstile(req.body?.turnstileToken, req))) {
            return res.status(400).json({ code: "auth/captcha-failed", message: "Captcha verification failed 🔴" });
        }

        // Sin pre-chequeo con getUserByEmail: si el email existe, Firebase lo dice
        // acá y se responde igual que un alta nueva.
        let created;
        try {
            created = await auth.createUser({ email, password })
        } catch (createError) {
            if (createError?.code === "auth/email-already-exists") {
                notifyExistingAccount(email, language)
                return res.status(201).json(created201)
            }
            throw createError
        }

        // Constancia de la aceptación. Versiones y URLs salen del servidor.
        // Sin constancia no queda cuenta: si falla, se borra el usuario recién creado.
        try {
            await LegalConsent.create({
                uid: created.uid,
                email,
                documents: Object.entries(LEGAL_DOCUMENTS).map(([type, doc]) => ({ type, version: doc.version, url: doc.url })),
                accepted: true,
                source: "register",
                ip: getClientIp(req),
                userAgent: String(req.headers["user-agent"] || "").slice(0, 500) || null,
            })
        } catch (consentError) {
            console.error("No se pudo guardar el consentimiento legal 🔴", consentError?.message);
            await auth.deleteUser(created.uid).catch((deleteError) =>
                console.error("No se pudo deshacer el usuario 🔴", deleteError?.message)
            );
            return res.status(500).send({ message: `Error creating user! 🔴` })
        }

        // Mail de verificación en el idioma del front, sin esperar el envío.
        // No se setea cookie: el usuario recién puede entrar cuando verifique.
        inBackground(() => sendVerificationEmail(email, language), "register-verify")

        return res.status(201).json(created201)
    } catch (error) {
        console.error("Error creating user! 🔴", error?.code, error?.message);
        res.status(500).send({ message: `Error creating user! 🔴` })
    }
})

// ─── POST /login ──────────────────────────────────────────────────────────────
authRouter.post("/login", loginLimiter, async (req, res) => {
    const email    = normalizeEmail(req.body?.email)
    const password = typeof req.body?.password === "string" ? req.body.password : ""
    const language = pickLanguage(req.body?.language)

    // Formato de email inválido: 400 (no depende de que la cuenta exista)
    if (!isValidEmail(email)) {
        return res.status(400).json({ code: "auth/invalid-email" });
    }
    if (!password) return invalidCredential(res);

    try {
        // 1. Reservar el intento ANTES de validar. Si está bloqueado, ni se
        //    consulta a Firebase (frena la fuerza bruta, también en paralelo).
        const slot = await reserveAttempt("login-failed", email, MAX_FAILED_ATTEMPTS, LOCK_MS, req);
        if (!slot.ok) {
            return res.status(429).json({ code: "auth/too-many-attempts", retryAfterMinutes: slot.retryAfterMinutes });
        }

        // 2. Validar credenciales contra la API de Firebase Auth
        let firebaseResponse;
        try {
            firebaseResponse = await axios.post(
                `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${process.env.FIREBASE_API_KEY}`,
                { email, password, returnSecureToken: true },
                { timeout: FIREBASE_TIMEOUT_MS }
            );
        } catch (firebaseError) {
            const errorCode = firebaseError.response?.data?.error?.message?.split(" ")[0];
            const loginErrors = ["INVALID_PASSWORD", "EMAIL_NOT_FOUND", "INVALID_LOGIN_CREDENTIALS", "USER_DISABLED", "INVALID_EMAIL"];
            if (loginErrors.includes(errorCode)) return invalidCredential(res);
            // Firebase también frena por su cuenta cuando detecta abuso
            if (errorCode === "TOO_MANY_ATTEMPTS_TRY_LATER") {
                return res.status(429).json({ code: "auth/too-many-attempts", retryAfterMinutes: LOCK_MINUTES });
            }
            throw firebaseError;
        }

        // 3. Contraseña correcta: el contador se limpia YA (antes de la clave,
        //    los legales o el email sin verificar)
        await resetAttempts("login-failed", email);

        const { idToken, localId: uid } = firebaseResponse.data;

        // 4. Verificar el token obtenido y obtener claims
        const decoded = await auth.verifyIdToken(idToken);

        // 5. Control de Baneo
        if (decoded.banned === true) {
            return res.status(403).json({ code: "auth/user-banned", message: "User is banned" });
        }

        // 5b. Restaurante desactivado por el superadmin: no entra nadie del restaurante.
        //     Solo se avisa con la contraseña ya validada, así no delata nada.
        const loginRole = verifyToken.roleOf(decoded);
        const loginTenant = verifyToken.tenantOf(decoded).tenantId;
        if (verifyToken.TENANT_ROLES.includes(loginRole) && loginTenant) {
            const tenantStatus = await verifyToken.tenantStatus(loginTenant);
            if (tenantStatus !== "active") {
                return res.status(403).json({ code: "RESTAURANT_DISABLED", message: "Account disabled" });
            }
        }

        // 6. Admin: segundo factor. Sin la clave de firma no se setea la cookie.
        if (decoded.admin === true) {
            const pinError = await checkAdminPin(req, res, email, req.body?.pin);
            if (pinError) return pinError;
        }

        // 7. Usuario normal sin email verificado (el admin queda exento). Como la
        //    contraseña es correcta, se le reenvía la verificación sin esperar
        //    (con el límite de 1 por minuto por casilla).
        if (decoded.admin !== true && decoded.email_verified !== true) {
            inBackground(() => sendVerificationEmail(email, language), "login-verify");
            return res.status(403).json({ code: "auth/email-not-verified", message: "Email not verified" });
        }

        // 8. Auditar
        await Audit.create({
            uid: uid,
            email: decoded.email,
            event: "login",
            ip: getClientIp(req),
            userAgent: String(req.headers["user-agent"] || "").slice(0, 500)
        });

        // 9. Cookie httpOnly (el token NO viaja en el body: el JS no lo puede leer)
        res.cookie("idToken", idToken, { ...COOKIE_BASE, maxAge: 60 * 60 * 1000 });

        // 10. Aviso al superadmin de cada ingreso a su cuenta (si no fue él, se entera)
        if (isPrivileged(decoded)) {
            const alert = { ip: getClientIp(req), userAgent: req.headers["user-agent"], country: req.headers["cf-ipcountry"] };
            inBackground(() => sendSuperadminLoginAlert(decoded.email, alert), "superadmin-login-alert");
        }

        const user = toUserPayload(decoded);
        return res.status(200).json({ user, isAdmin: user.admin });

    } catch (error) {
        console.error("Login Error 🔴", error?.response?.data?.error?.message || error?.code || error?.message);
        return res.status(500).json({ message: "Internal Server Error" });
    }
});

// ─── POST /logout ─────────────────────────────────────────────────────────────
// El token se lee de la cookie (antes venía en el body desde el SDK de Firebase)
authRouter.post("/logout", async (req, res) => {
    const idToken = req.cookies?.idToken
    try {
        if (idToken) {
            const decoded = await auth.verifyIdToken(idToken)
            await Audit.create({
                uid: decoded.uid,
                email: decoded.email,
                event: "logout",
                ip: getClientIp(req),
                userAgent: req.headers["user-agent"]
            })
        }
        res.clearCookie("idToken", COOKIE_BASE);
        return res.status(200).json({ message: "Logout audited! 🟢" })
    } catch (error) {
        console.error(esProduccion ? `Logout fallback! 🔴` : `Logout fallback! 🔴 ${error}`);
        // 200 igual: la cookie se borra aunque el token ya no sirva
        res.clearCookie("idToken", COOKIE_BASE);
        return res.status(200).json({ message: "Logout fallback! 🟡" });
    }
})


// ─── POST /reset-password ─────────────────────────────────────────────────────
// El link lo genera Firebase (Admin SDK) y sale por SMTP con la plantilla de DeepDev.
// Responde SIEMPRE lo mismo y al instante, exista o no el email: el envío va
// en segundo plano (con el límite de 1 por minuto por casilla).
authRouter.post("/reset-password", loginLimiter, async (req, res) => {
    const email = normalizeEmail(req.body?.email);
    if (!isValidEmail(email)) {
        return res.status(400).json({ code: "auth/invalid-email" });
    }
    const language = pickLanguage(req.body?.language);

    inBackground(async () => {
        try {
            // Baneados y cuentas deshabilitadas no reciben link
            const userRecord = await auth.getUserByEmail(email);
            if (userRecord.disabled || userRecord.customClaims?.banned === true) return;
            // La contraseña del superadmin NO se resetea desde la web: si alguien
            // entra a su mail, no puede tomar la cuenta. Se cambia solo por script.
            // Al cliente se le responde igual (200), así no delata qué cuenta es.
            if (isPrivileged(userRecord.customClaims)) {
                console.warn(`RESET_BLOCKED_PRIVILEGED // ip=${getClientIp(req)}`);
                return;
            }
            await sendPasswordResetEmail(email, language);
        } catch (error) {
            if (error?.code === "auth/user-not-found") return;
            throw error;
        }
    }, "reset-password");

    return res.status(200).json({ ok: true });
});

// ─── POST /admin/ban-user ─────────────────────────────────────────────────────
// Acción sensible: además del token de admin, consulta fresca a Firebase y clave de firma
authRouter.post("/admin/ban-user", adminMiddleware, requireFreshAdmin, requireSignature("usuarios"), async (req, res) => {
    const email = normalizeEmail(req.body?.email)
    if (!isValidEmail(email)) {
        return res.status(400).json({ message: "Email is required to ban a user! 🔴" })
    }
    try {
        const user = await auth.getUserByEmail(email)
        const currentClaims = user.customClaims || {}

        if (user.uid === req.user.uid) {
            return res.status(403).json({ message: "No podés banear tu propia cuenta. 🔴" })
        }
        if (currentClaims.admin === true) {
            return res.status(403).json({ message: "No se pueden banear cuentas admin. 🔴" })
        }

        // Merge: setCustomUserClaims REEMPLAZA todo el objeto. Sin el spread
        // se borrarían el resto de las claims del usuario.
        await auth.setCustomUserClaims(user.uid, {
            ...currentClaims,
            banned: true,
            bannedAt: Date.now(),
            bannedReason: "Banned directly by admin."
        })
        await auth.revokeRefreshTokens(user.uid) // Corta sus sesiones al instante

        await Audit.create({
            uid: user.uid,
            email: user.email,
            event: "forced_logout",
            ip: getClientIp(req),
            metadata: { action: "ban", by: req.user.email || req.user.uid }
        }).catch(() => {});

        return res.status(200).json({ message: "User banned successfully! 🟢" })
    } catch (error) {
        if (error?.code === "auth/user-not-found") {
            return res.status(404).json({ message: "User not found! 🔴" })
        }
        console.error(esProduccion ? `Error banning user 🔴` : `Error banning user 🔴 ${error}`);
        return res.status(500).json({ message: "Error banning user! 🔴" });
    }
})

// ─── POST /unban-user ─────────────────────────────────────────────────────────
// Acción sensible: además del token de admin, consulta fresca a Firebase y clave de firma
authRouter.post("/unban-user", adminMiddleware, requireFreshAdmin, requireSignature("usuarios"), async (req, res) => {
    const { uid } = req.body || {}
    if (typeof uid !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(uid)) {
        return res.status(400).json({ message: "User UID is required! 🔴" })
    }
    try {
        const user = await auth.getUser(uid)

        // Quita solo los datos del ban y conserva el resto de las claims
        const { banned, bannedAt, bannedReason, ...restClaims } = user.customClaims || {};
        await auth.setCustomUserClaims(uid, { ...restClaims, banned: false })
        await auth.revokeRefreshTokens(uid)

        // Reseteo intentos fallidos (se guardan por email)
        await Audit.findOneAndUpdate(
            { email: normalizeEmail(user.email), event: "login-failed" },
            { $set: { attempts: 0, lastAttemptAt: null } }
        )
        await Audit.create({
            uid,
            email: user.email,
            event: "forced_logout",
            ip: getClientIp(req),
            metadata: { action: "unban", by: req.user.email || req.user.uid }
        });
        return res.status(200).json({ message: "User unbanned successfully! 🟢" });

    } catch (error) {
        if (error?.code === "auth/user-not-found") {
            return res.status(404).json({ message: "User not found! 🔴" })
        }
        console.error(esProduccion ? `Error unbanning user! 🔴` : `Error unbanning user! 🔴 ${error}`);
        return res.status(500).json({ message: "Error unbanning user! 🔴" });
    }
})

// ─── GET /check-auth ──────────────────────────────────────────────────────────
// verifyToken ya validó el token (con checkRevoked) y dejó las claims en req.user
authRouter.get("/check-auth", verifyToken, (req, res) => {
    const user = toUserPayload(req.user);
    return res.status(200).json({ authenticated: true, user, isAdmin: user.admin });
});

// ─── GET /me ──────────────────────────────────────────────────────────────────
// Lo usa PrivateRoute para preguntar el rol real al servidor
authRouter.get("/me", verifyToken, checkBanned, (req, res) => {
    res.set("Cache-Control", "no-store");
    return res.status(200).json({ user: toUserPayload(req.user) });
});

// ═══════════════════════════════════════════════════════════════════════════════
//  ZONAS PROTEGIDAS — detección de acceso indebido (Burp)
// ═══════════════════════════════════════════════════════════════════════════════
// Para sumar otra zona en el futuro: agregala acá, creá su ruta abajo y sumala
// a los enum de SecurityIncidentSchema.
// allows(claims) recibe las claims del token verificado (o las actuales de Firebase).
const PROTECTED_ZONES = {
    // Panel del DUEÑO del restaurante (AdminDashboard, ruta /admin): rol admin
    // con su restaurante en el token. Un cliente, encargado o camarero que llegue
    // rompiendo el PrivateRoute queda registrado y baneado.
    admin: {
        allows: (c) => c?.role === "admin" && typeof c?.tenantId === "string" && /^[a-f0-9]{24}$/i.test(c.tenantId),
        type:   "unauthorized-admin-access",
        reason: "Unauthorized restaurant admin access attempt",
    },
    // Panel de DeepDev (SuperAdminDashboard): hace falta el rol Y la claim admin,
    // las dos escritas solo por makeAdmin.js. Un dueño de restaurante no la tiene.
    superadmin: {
        allows: (c) => c?.role === "superadmin" && c?.admin === true,
        type:   "unauthorized-superadmin-access",
        reason: "Unauthorized superadmin access attempt",
    },
        // Sistema de Drive y reuniones (/sistema): el DUEÑO del restaurante
    sistema: {
        allows: (c) => c?.role === "admin" && typeof c?.tenantId === "string" && /^[a-f0-9]{24}$/i.test(c.tenantId),
        type:   "unauthorized-sistema-access",
        reason: "Unauthorized sistema (Drive and meetings) access attempt",
    },

};

// Lo llama cada panel protegido al montar. Si el token firmado NO tiene el rol
// de la zona, alguien llegó al panel manipulando respuestas (Burp): se registra
// el incidente, se banea la cuenta, se revocan sus sesiones y se borra la cookie.
const verifyZoneAccess = (zoneKey) => async (req, res) => {
    const zone    = PROTECTED_ZONES[zoneKey];
    const decoded = req.user;

    // Acceso legítimo (según el token verificado y firmado por Firebase)
    if (zone.allows(decoded) && decoded.banned !== true) {
        return res.status(200).json({ ok: true });
    }

    const now = Date.now();
    const str = (v, max = 300) => (v == null ? null : String(v).slice(0, max));

    let userRecord = null;
    try {
        userRecord = await auth.getUser(decoded.uid);
    } catch (err) {
        console.error(esProduccion ? "verify-zone getUser failed 🔴" : `verify-zone getUser failed 🔴 ${err}`);
    }
    const currentClaims = userRecord?.customClaims || {};

    // Caso legítimo: le acaban de dar el rol y su token todavía es el viejo.
    // No es un ataque → no se banea, solo se pide volver a iniciar sesión.
    if (zone.allows(currentClaims) && currentClaims.banned !== true) {
        return res.status(409).json({ code: "SESSION_REFRESH_REQUIRED", message: "Volvé a iniciar sesión." });
    }

    // ── Ban (merge: conserva el resto de las claims) ─────────────────────────
    // Nunca se banea automáticamente una cuenta admin.
    let actionTaken = "banned";
    let actionError = null;
    try {
        if (currentClaims.admin === true || decoded.admin === true) {
            actionTaken = "skipped-admin";
        } else if (decoded.banned === true || currentClaims.banned === true) {
            actionTaken = "already-banned";
            await auth.revokeRefreshTokens(decoded.uid);
        } else {
            await auth.setCustomUserClaims(decoded.uid, {
                ...currentClaims,
                banned:       true,
                bannedAt:     now,
                bannedReason: zone.reason,
            });
            await auth.revokeRefreshTokens(decoded.uid);
        }
    } catch (err) {
        actionTaken = "ban-failed";
        actionError = str(err?.message, 500);
        console.error(esProduccion ? "verify-zone ban failed 🔴" : `verify-zone ban failed 🔴 ${err}`);
    }

    // ── Registro del incidente ───────────────────────────────────────────────
    let incidentId = null;
    try {
        const incident = await SecurityIncident.create({
            type:             zone.type,
            zone:             zoneKey,
            uid:              decoded.uid,
            email:            decoded.email || userRecord?.email || null,
            emailVerified:    userRecord?.emailVerified ?? decoded.email_verified ?? null,
            accountCreatedAt: userRecord?.metadata?.creationTime ? new Date(userRecord.metadata.creationTime) : null,
            lastSignInAt:     userRecord?.metadata?.lastSignInTime ? new Date(userRecord.metadata.lastSignInTime) : null,

            ip:             getClientIp(req),
            ipChain:        str(req.headers["x-forwarded-for"]),
            country:        str(req.headers["cf-ipcountry"], 10),
            userAgent:      str(req.headers["user-agent"], 500),
            acceptLanguage: str(req.headers["accept-language"], 200),
            referer:        str(req.headers["referer"], 500),
            origin:         str(req.headers["origin"], 200),

            method:        req.method,
            endpoint:      str(req.originalUrl, 200),
            attemptedPath: str(req.body?.path, 200),
            attemptedTab:  str(req.body?.tab, 50),

            tokenClaims: {
                admin:  decoded.admin === true,
                banned: decoded.banned === true,
                role:   str(decoded.role, 20),
            },
            signInProvider: str(decoded.firebase?.sign_in_provider, 50),
            tokenIssuedAt:  decoded.iat ? new Date(decoded.iat * 1000) : null,
            tokenAuthTime:  decoded.auth_time ? new Date(decoded.auth_time * 1000) : null,

            actionTaken,
            actionError,
            detectedAt: new Date(now),
        });
        incidentId = String(incident._id);
    } catch (err) {
        console.error(esProduccion ? "SECURITY_INCIDENT save failed 🔴" : `SECURITY_INCIDENT save failed 🔴 ${err}`);
    }

    // Queda también en la auditoría general
    try {
        await Audit.create({
            uid:       decoded.uid,
            email:     decoded.email,
            event:     "security-threat",
            ip:        getClientIp(req),
            userAgent: req.headers["user-agent"],
            metadata:  { reason: zone.type, incidentId, actionTaken },
        });
    } catch (err) {
        console.error(esProduccion ? "Audit security-threat failed 🔴" : `Audit security-threat failed 🔴 ${err}`);
    }

    console.warn(`🚨 SECURITY_THREAT // ${zone.type} uid=${decoded.uid} email=${decoded.email} ip=${getClientIp(req)} action=${actionTaken}`);

    // ── Cerrar la sesión en el navegador (salvo admin, que no se banea) ──────
    if (actionTaken !== "skipped-admin") {
        res.clearCookie("idToken", COOKIE_BASE);
    }

    return res.status(403).json({
        code:    "SECURITY_THREAT",
        message: "Unauthorized access attempt detected.",
        incidentId,
    });
};

// ─── POST /security/verify-admin-access ───── (AdminDashboard: panel del dueño)
// Fuera del prefijo /admin a propósito, para que no choque con otros routers.
// zoneEntry: IP bloqueada → 403 · sin sesión válida → strike a la IP · si no,
// pasa a verifyZoneAccess, que banea si la cuenta no es admin.
authRouter.post("/security/verify-admin-access", adminMiddleware.zoneEntry, verifyZoneAccess("admin"));

// ─── POST /security/verify-superadmin-access ───────────── (SuperAdminDashboard)
// Mismo circuito: sin sesión → strike a la IP; con sesión pero sin rol
// superadmin (un cliente o un dueño que rompió el PrivateRoute) → ban + incidente.
authRouter.post("/security/verify-superadmin-access", adminMiddleware.zoneEntry, verifyZoneAccess("superadmin"));
// ─── POST /security/verify-sistema-access ───────────────────── (Sistema.tsx)
authRouter.post("/security/verify-sistema-access", adminMiddleware.zoneEntry, verifyZoneAccess("sistema"));
// ─── POST /security/admin-visit ───────────────────────────────── (PrivateRoute)
// Visita a /admin sin sesión: suma un strike a la IP (10 en 1 h → bloqueo 1 h).
// No lee la cookie, así que nunca banea una cuenta.
authRouter.post("/security/admin-visit", adminMiddleware.zoneVisit);


// ═══════════════════════════════════════════════════════════════════════════════
//  CUENTA DEL USUARIO: confirmar con la contraseña, cambiarla y borrar la cuenta
// ═══════════════════════════════════════════════════════════════════════════════
// Las acciones sensibles de la cuenta (borrarla, cambiar la contraseña, dejar de
// recibir mails desde el dashboard) piden la contraseña otra vez: con una sesión
// robada (una compu abierta) no alcanza. Se valida contra Firebase con el email
// del TOKEN (nunca del body) y el uid que devuelve tiene que ser el mismo.
// Intentos: el mismo bloqueo atómico del login, con su propio contador
// (5 fallos → 15 min), así no se bloquea el login de la cuenta.
// Devuelve true si está bien; si no, ya respondió.
// Límite propio de las acciones de cuenta (aparte del de login/registro)
const { rateLimit } = require("express-rate-limit")
const accountLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: "draft-8", legacyHeaders: false,
    keyGenerator: loginLimiter.clientKey, message: { code: "TOO_MANY_REQUESTS" },
})

async function confirmPassword(req, res, password) {
    const email = normalizeEmail(req.user?.email);
    if (!isValidEmail(email)) { res.status(403).json({ code: "FORBIDDEN" }); return false; }
    if (typeof password !== "string" || !password || password.length > 200) {
        res.status(400).json({ code: "auth/password-required" });
        return false;
    }
    const slot = await reserveAttempt("reauth-failed", email, MAX_FAILED_ATTEMPTS, LOCK_MS, req);
    if (!slot.ok) {
        res.status(429).json({ code: "auth/too-many-attempts", retryAfterMinutes: slot.retryAfterMinutes });
        return false;
    }
    try {
        const { data } = await axios.post(
            `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${process.env.FIREBASE_API_KEY}`,
            { email, password, returnSecureToken: false },
            { timeout: FIREBASE_TIMEOUT_MS }
        );
        if (data?.localId !== req.user.uid) {
            res.status(401).json({ code: "auth/wrong-password", attemptsLeft: Math.max(0, MAX_FAILED_ATTEMPTS - slot.attempts) });
            return false;
        }
    } catch (firebaseError) {
        const errorCode = firebaseError.response?.data?.error?.message?.split(" ")[0];
        if (["INVALID_PASSWORD", "INVALID_LOGIN_CREDENTIALS", "EMAIL_NOT_FOUND", "USER_DISABLED", "INVALID_EMAIL"].includes(errorCode)) {
            // Acá el "te quedan X" no delata nada: la persona ya tiene sesión en esta cuenta
            res.status(401).json({ code: "auth/wrong-password", attemptsLeft: Math.max(0, MAX_FAILED_ATTEMPTS - slot.attempts) });
            return false;
        }
        if (errorCode === "TOO_MANY_ATTEMPTS_TRY_LATER") {
            res.status(429).json({ code: "auth/too-many-attempts", retryAfterMinutes: LOCK_MINUTES });
            return false;
        }
        throw firebaseError;
    }
    await resetAttempts("reauth-failed", email);
    return true;
}

// ─── POST /account/change-password ────────────────────────────────────────────
// Contraseña actual + nueva. Después se cierran TODAS las sesiones (también las
// de otros dispositivos) y hay que volver a entrar. La del superadmin no se
// cambia desde la web (solo por script), igual que el reset.
authRouter.post("/account/change-password", accountLimiter, verifyToken, async (req, res) => {
    const { currentPassword, newPassword } = req.body || {};
    if (Object.keys(req.body || {}).some((k) => !["currentPassword", "newPassword"].includes(k))) {
        return res.status(400).json({ code: "VALIDATION_ERROR" });
    }
    if (isPrivileged(req.user)) return res.status(403).json({ code: "FORBIDDEN" });
    if (typeof newPassword !== "string" || !PASSWORD_RE.test(newPassword)) {
        return res.status(400).json({ code: "auth/weak-password" });
    }
    if (newPassword === currentPassword) return res.status(400).json({ code: "auth/same-password" });
    try {
        if (!(await confirmPassword(req, res, currentPassword))) return;
        await auth.updateUser(req.user.uid, { password: newPassword });
        await auth.revokeRefreshTokens(req.user.uid); // afuera en todos lados
        await Audit.create({
            uid: req.user.uid, email: req.user.email, event: "password-change",
            ip: getClientIp(req), userAgent: String(req.headers["user-agent"] || "").slice(0, 500),
        }).catch(() => {});
        res.clearCookie("idToken", COOKIE_BASE);
        return res.status(200).json({ ok: true, reloginRequired: true });
    } catch (error) {
        if (error?.code === "auth/invalid-password") return res.status(400).json({ code: "auth/weak-password" });
        console.error("Cambio de contraseña 🔴", error?.code || error?.message);
        return res.status(500).json({ code: "INTERNAL_ERROR" });
    }
});

// ─── POST /account/delete ─────────────────────────────────────────────────────
// Borrar la cuenta (RGPD / Apple): solo clientes. Pide la contraseña y que
// confirm sea true. Anula su ficha del club (sin datos personales), borra el
// usuario de Firebase y cierra la sesión. Las constancias legales se conservan
// (prueba del consentimiento). Si tiene un cupón aplicado en una mesa abierta, espera.
authRouter.post("/account/delete", accountLimiter, verifyToken, verifyToken.requireRole("cliente"), async (req, res) => {
    const body = req.body || {};
    if (body.confirm !== true || Object.keys(body).some((k) => !["password", "confirm"].includes(k))) {
        return res.status(400).json({ code: "VALIDATION_ERROR" });
    }
    if (isPrivileged(req.user)) return res.status(403).json({ code: "FORBIDDEN" });
    try {
        if (!(await confirmPassword(req, res, body.password))) return;
        // require diferido: loyaltyRouter también usa este archivo (confirmPassword)
        const forgot = await require("./loyaltyRouter").forgetCustomer(req.user.uid);
        if (!forgot.ok) return res.status(409).json({ code: forgot.code });
        await auth.deleteUser(req.user.uid);
        await Audit.create({
            uid: req.user.uid, email: req.user.email, event: "account-delete",
            ip: getClientIp(req), userAgent: String(req.headers["user-agent"] || "").slice(0, 500),
        }).catch(() => {});
        res.clearCookie("idToken", COOKIE_BASE);
        return res.status(200).json({ ok: true });
    } catch (error) {
        console.error("Borrar cuenta 🔴", error?.code || error?.message);
        return res.status(500).json({ code: "INTERNAL_ERROR" });
    }
});

module.exports = authRouter
module.exports.confirmPassword = confirmPassword