// Clave de firma para cualquier cambio del panel.
// Uso: router.post(ruta, adminMiddleware, requireFreshAdmin, requireSignature("calendario"), handler)
// Lee req.body.pin, lo verifica y lo borra del body antes de seguir.
const AdminSignGuard = require("../models/AdminSignGuard");
const ConfigAudit = require("../models/ConfigAudit");
const { verifyPin } = require("../utils/signPin");

const esProduccion = (process.env.NODE_ENV === "production");
const MAX_FAILED_ATTEMPTS = 5;
const LOCK_MINUTES = 15;

async function audit(req, section, result, summary) {
    try {
        await ConfigAudit.create({
            adminUid: req.freshAdmin?.uid || req.user?.uid || null,
            adminEmail: req.freshAdmin?.email || null,
            section,
            result,
            summary: summary ?? null,
            ip: req.ip,
            userAgent: String(req.get("user-agent") || "").slice(0, 200),
        });
    } catch (error) {
        // La auditoría nunca debe frenar la operación
        console.error(esProduccion ? "No se pudo auditar 🟠" : `No se pudo auditar 🟠 ${error}`);
    }
}

// ── Reserva atómica del intento ──────────────────────────────────────────────
// Antes: se leía el bloqueo, se verificaba la clave y recién después se sumaba
// el fallo. Con pedidos en paralelo, todos pasaban la lectura y se probaban
// muchas más de 5 claves. Ahora el intento se reserva ANTES de verificar y solo
// si quedan intentos: el sexto pedido simultáneo ya no llega a verifyPin.
async function reserveAttempt(adminUid) {
    const now = new Date();
    // El documento existe siempre
    await AdminSignGuard.updateOne(
        { adminUid },
        { $setOnInsert: { adminUid, failedCount: 0, lockedUntil: null } },
        { upsert: true }
    );
    // Suma 1 solo si no está bloqueado y todavía no llegó al máximo
    const guard = await AdminSignGuard.findOneAndUpdate(
        {
            adminUid,
            failedCount: { $lt: MAX_FAILED_ATTEMPTS },
            $or: [{ lockedUntil: null }, { lockedUntil: { $lte: now } }],
        },
        { $inc: { failedCount: 1 }, $set: { lastFailedAt: now } },
        { returnDocument: "after" }
    );
    if (guard) return { ok: true, attempts: guard.failedCount };

    const current = await AdminSignGuard.findOne({ adminUid }).lean();
    return { ok: false, lockedUntil: current?.lockedUntil && current.lockedUntil > now ? current.lockedUntil : null };
}

// Llegó al máximo con este fallo: bloquea 15 minutos y deja el contador en cero
async function lockSignature(adminUid) {
    const lockedUntil = new Date(Date.now() + LOCK_MINUTES * 60 * 1000);
    await AdminSignGuard.updateOne({ adminUid }, { $set: { lockedUntil, failedCount: 0 } });
    return lockedUntil;
}

async function resetAttempts(adminUid) {
    await AdminSignGuard.updateOne({ adminUid }, { $set: { failedCount: 0, lockedUntil: null } });
}

const timeMadrid = (date) =>
    new Intl.DateTimeFormat("es-ES", { hour: "2-digit", minute: "2-digit", timeZone: "Europe/Madrid" }).format(date);

function requireSignature(section) {
    return async (req, res, next) => {
        const adminUid = req.freshAdmin?.uid || req.user?.uid;
        const pin = req.body?.pin;
        if (req.body) delete req.body.pin;

        if (!adminUid) return res.status(401).json({ message: "Unauthorized" });

        try {
            // 1. Reserva del intento (incluye el chequeo de bloqueo)
            const slot = await reserveAttempt(adminUid);
            if (!slot.ok) {
                await audit(req, section, "locked");
                return res.status(429).json({
                    message: "CLAVE_BLOQUEADA",
                    detail: slot.lockedUntil
                        ? `Demasiados intentos fallidos. Probá de nuevo después de las ${timeMadrid(slot.lockedUntil)}.`
                        : "Demasiados intentos fallidos. Probá de nuevo en unos minutos.",
                    lockedUntil: slot.lockedUntil,
                });
            }

            // 2. Clave
            let ok = false;
            try {
                ok = await verifyPin(typeof pin === "string" ? pin : "");
            } catch (error) {
                console.error(esProduccion ? "Clave de firma sin configurar 🔴" : `Clave de firma sin configurar 🔴 ${error}`);
                return res.status(500).json({
                    message: "CLAVE_NO_CONFIGURADA",
                    detail: "La clave de firma no está configurada en el servidor.",
                });
            }

            if (!ok) {
                await audit(req, section, "bad_pin");
                if (slot.attempts >= MAX_FAILED_ATTEMPTS) {
                    const lockedUntil = await lockSignature(adminUid);
                    return res.status(429).json({
                        message: "CLAVE_BLOQUEADA",
                        detail: `Clave incorrecta. La firma queda bloqueada ${LOCK_MINUTES} minutos.`,
                        lockedUntil,
                    });
                }
                const remaining = MAX_FAILED_ATTEMPTS - slot.attempts;
                return res.status(401).json({
                    message: "CLAVE_INCORRECTA",
                    detail: `Clave incorrecta. ${remaining === 1 ? "Queda 1 intento" : `Quedan ${remaining} intentos`}.`,
                    remaining,
                });
            }

            await resetAttempts(adminUid);
            req.signedSection = section;
            next();
        } catch (error) {
            console.error(esProduccion ? "Error verificando la firma 🔴" : `Error verificando la firma 🔴 ${error}`);
            return res.status(500).json({ message: "ERROR_INTERNO", detail: "No se pudo verificar la firma." });
        }
    };
}

module.exports = { requireSignature, audit };