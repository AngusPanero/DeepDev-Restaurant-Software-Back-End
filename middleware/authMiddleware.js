const auth = require("../config/firebase")

const esProduccion = (process.env.NODE_ENV === 'production');

// Usuarios normales (no admin) tienen que tener el email verificado para usar la API.
const REQUIRE_EMAIL_VERIFIED = true;

// ─── Roles ────────────────────────────────────────────────────────────────────
// superadmin = DeepDev (también tiene admin: true para la zona /admin y el 2º factor)
// admin = dueño del restaurante · encargado · repartidor · cliente (pedidos online)
// Camareros, cocina y barra no tienen cuenta: usan un dispositivo vinculado + signPin.
const ROLES = ["superadmin", "admin", "encargado", "repartidor", "cliente"];
// Roles que pertenecen a un restaurante: sin tenantId en el token, no pasan
const TENANT_ROLES = ["admin", "encargado", "repartidor"];

const OBJECT_ID = /^[a-f0-9]{24}$/i;
const MAX_BRANCHES_IN_TOKEN = 20;

// Rol efectivo según el token firmado. Si no hay role (cuentas viejas): el
// admin de DeepDev es superadmin y el resto, cliente. Nunca se confía en el body.
const roleOf = (decoded) => {
    if (ROLES.includes(decoded?.role)) return decoded.role;
    return decoded?.admin === true ? "superadmin" : "cliente";
};

// Restaurante y locales del usuario, sacados del token (claims escritas solo por el back)
const tenantOf = (decoded) => ({
    tenantId: typeof decoded?.tenantId === "string" && OBJECT_ID.test(decoded.tenantId) ? decoded.tenantId : null,
    branchIds: Array.isArray(decoded?.branchIds)
        ? decoded.branchIds.filter((id) => typeof id === "string" && OBJECT_ID.test(id)).slice(0, MAX_BRANCHES_IN_TOKEN)
        : [],
});

const verifyToken = async (req, res, next) => {
    try {
        const token =
        req.cookies?.idToken || // NAVEGADOR
        req.headers.authorization?.split(" ")[1]; // POSTMAN

        if(!token){
            return res.status(401).json({ message: "No credentials! 🔴" })
        }

        // checkRevoked = true → si se revocaron las sesiones (ban, unban,
        // cambio de contraseña, de rol o de local), el token viejo deja de servir
        // al instante en vez de seguir valiendo hasta 1 hora.
        const decoded = await auth.verifyIdToken(token, true)

        // Un token se puede conseguir directo contra Firebase con la API key,
        // sin pasar por /login. Por eso las reglas del login se aplican acá,
        // en cada pedido:

        // 1) Baneado → afuera, aunque el token sea nuevo y válido
        if (decoded.banned === true) {
            return res.status(403).json({ code: "USER_BANNED", message: "User is banned" })
        }

        // 2) Usuario normal sin email verificado → afuera (admin de DeepDev exento)
        if (REQUIRE_EMAIL_VERIFIED && decoded.admin !== true && decoded.email_verified !== true) {
            return res.status(403).json({ code: "auth/email-not-verified", message: "Email not verified" })
        }

        req.user = decoded // Claims verificadas por Firebase
        req.role = roleOf(decoded)
        req.tenant = tenantOf(decoded) // SIEMPRE de acá, nunca de body, query o params

        next()
    } catch (error) {
        if (error?.code === "auth/id-token-revoked") {
            return res.status(401).json({ code: "auth/session-revoked", message: "Session revoked" });
        }
        console.error(esProduccion ? `Unauthorized! 🔴`: `Unauthorized! 🔴 ${error}`);
        return res.status(401).json({ message: "Unauthorized" });
    }
}

// ─── verifyToken.requireRole("admin", "encargado") ───────────────────────────
// Va DESPUÉS de verifyToken. El superadmin no pasa automáticamente por las
// rutas de un restaurante: hay que listarlo (y el soporte va con permiso del cliente).
verifyToken.requireRole = (...allowed) => {
    const invalid = allowed.filter((r) => !ROLES.includes(r));
    if (invalid.length) throw new Error(`requireRole: roles inexistentes ${invalid.join(", ")}`);

    return async (req, res, next) => {
        const role = req.role;
        if (!role || !allowed.includes(role)) {
            console.warn(`ROLE_DENIED 🔴 uid=${req.user?.uid} role=${role} ${req.method} ${req.originalUrl}`);
            return res.status(403).json({ code: "FORBIDDEN" });
        }
        if (!TENANT_ROLES.includes(role)) return next();

        // Un rol de restaurante sin restaurante en el token es un token mal armado
        const tenantId = req.tenant?.tenantId;
        if (!tenantId) return res.status(403).json({ code: "FORBIDDEN" });

        // Restaurante desactivado por el superadmin o inexistente: afuera. Se chequea
        // acá y no solo en /login porque un token se puede pedir directo a Firebase.
        try {
            const status = await tenantStatus(tenantId);
            if (status === "disabled") return res.status(403).json({ code: "RESTAURANT_DISABLED" });
            if (status !== "active") return res.status(403).json({ code: "FORBIDDEN" });
        } catch (error) {
            // Sin base de datos no se puede saber: se corta (fail closed)
            console.error(esProduccion ? "tenantStatus falló 🔴" : `tenantStatus falló 🔴 ${error}`);
            return res.status(503).json({ code: "SERVICE_UNAVAILABLE" });
        }
        next();
    };
};

// ─── Estado del restaurante, con caché corta ─────────────────────────────────
// Evita una consulta a Mongo por pedido. Cuando el superadmin desactiva, borra
// la entrada (forgetTenant) y además revoca las sesiones de sus cuentas; con
// varias instancias de Render, las otras se enteran en 30 s como máximo.
const TENANT_CACHE_MS  = 30 * 1000;
const TENANT_CACHE_MAX = 5000;
const tenantCache = new Map(); // tenantId → { status, at }

async function tenantStatus(tenantId) {
    const hit = tenantCache.get(tenantId);
    if (hit && Date.now() - hit.at < TENANT_CACHE_MS) return hit.status;

    // require acá adentro: el middleware se carga antes que los modelos
    const Tenant = require("../models/TenantSchema");
    const tenant = await Tenant.findById(tenantId).select("status").lean();
    const status = tenant?.status || "missing";

    if (tenantCache.size >= TENANT_CACHE_MAX) tenantCache.clear();
    tenantCache.set(tenantId, { status, at: Date.now() });
    return status;
}

verifyToken.forgetTenant = (tenantId) => tenantCache.delete(String(tenantId));
verifyToken.tenantStatus = tenantStatus;

// ─── verifyToken.requireBranch("branchId") ───────────────────────────────────
// Para rutas con un local en la URL (/branches/:branchId/...). Va DESPUÉS de requireRole.
// - admin: cualquier local de SU restaurante (el handler igual busca con { _id, tenantId })
// - encargado / repartidor: solo los locales de su token
// - el resto: no
// Si el local no le corresponde responde 404 (no confirma que exista).
verifyToken.requireBranch = (param = "branchId") => (req, res, next) => {
    const branchId = req.params?.[param];
    if (typeof branchId !== "string" || !OBJECT_ID.test(branchId)) {
        return res.status(404).json({ code: "NOT_FOUND" });
    }
    const { tenantId, branchIds } = req.tenant || {};
    if (req.role === "admin" && tenantId) return next();
    if (["encargado", "repartidor"].includes(req.role) && branchIds?.includes(branchId)) return next();
    return res.status(404).json({ code: "NOT_FOUND" });
};

verifyToken.ROLES = ROLES;
verifyToken.TENANT_ROLES = TENANT_ROLES;
verifyToken.roleOf = roleOf;
verifyToken.tenantOf = tenantOf;

module.exports = verifyToken