// ─────────────────────────────────────────────────────────────────────────────
// Equipos del local (/local): tablets de sala, pantallas de cocina, móviles.
//
// Un equipo NO tiene cuenta de Firebase. Se identifica con dos cosas a la vez:
//   1. Credencial en cookie httpOnly (path /device): el JS no la puede leer.
//   2. Firma de cada pedido con una llave ECDSA P-256 que la tablet generó
//      como NO exportable (WebCrypto + IndexedDB): ni siquiera el propio
//      navegador puede sacarla. Copiar la cookie a otra computadora no sirve.
//
// Cada pedido firmado lleva:
//   X-Device-Ts     hora en ms (se acepta ±60 s)
//   X-Device-Nonce  valor al azar, usable una sola vez (anti-replay)
//   X-Device-Sig    firma de  MÉTODO \n RUTA \n TS \n NONCE \n SHA256(body)
//
// Sobre eso, el empleado entra con su nombre + signPin (bloqueo a los 5 fallos)
// y su sesión queda atada a ESTE equipo: 10 min sin uso o 12 h y se corta.
// Con el local "cerrado al público" solo entran encargado y dueño.
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const crypto = require("crypto")
const { z } = require("zod")
const { rateLimit } = require("express-rate-limit")
const deviceRouter = express.Router()

const Device = require("../models/DeviceSchema")
const Tenant = require("../models/TenantSchema")
const Branch = require("../models/BranchSchema")
const Employee = require("../models/EmployeeSchema")
const FloorPlan = require("../models/FloorPlanSchema")
const { recordConflict } = require("../models/DeviceOpSchema")
const { clientKey } = require("../middleware/rateLimitMiddleware")
const { verifyPinHash, EMPLOYEE_PIN_REGEX } = require("../utils/signPin")
const { SCHEDULE_ROLES } = require("../models/ScheduleSchema")
const { TimeEntry } = require("../models/TimeEntrySchema")
// scheduleRouter usa este archivo: se pide recién al usarlo (si no, se requieren en círculo)
const schedule = () => require("./scheduleRouter")

// Última acción de cada empleado mientras está fichado: es la prueba de que seguía
// trabajando si se olvida la salida o la ficha lejos del local. Una escritura por
// persona por minuto como máximo; solo cuentan acciones (no las consultas automáticas).
const activityMarks = new Map()
function markActivity(tenantId, employeeId) {
    const k = String(employeeId)
    const now = Date.now()
    if (now - (activityMarks.get(k) || 0) < 60_000) return
    if (activityMarks.size > 5000) activityMarks.clear()
    activityMarks.set(k, now)
    TimeEntry.updateOne({ tenantId, employeeId, status: "open" }, { $max: { lastActivityAt: new Date(now) } }).catch(() => {})
}

const esProduccion = process.env.NODE_ENV === "production"
const OBJECT_ID = /^[a-f0-9]{24}$/i
const B64URL = /^[A-Za-z0-9_-]+$/

const DEVICE_COOKIE = "dd_device"
const COOKIE_MAX_AGE = 400 * 24 * 60 * 60 * 1000 // el máximo que aceptan los navegadores
const COOKIE = esProduccion
    ? { httpOnly: true, sameSite: "lax", secure: true, domain: process.env.COOKIE_DOMAIN, path: "/device" }
    : { httpOnly: true, sameSite: "none", secure: true, path: "/device" }

const CLOCK_SKEW_MS = 60 * 1000
const NONCE_TTL_MS = 2 * CLOCK_SKEW_MS + 10 * 1000
const NONCE_MAX = 50_000
// Cada cuánto se guarda el último contacto del equipo. Además de mostrar "en línea" en el panel,
// sirve para saber si un camarero sigue conectado (avisos de "listo" para cualquiera).
const SEEN_EVERY_MS = 20 * 1000
const ONLINE_MS = 70 * 1000 // sin pedidos en ese tiempo = equipo apagado, bloqueado o sin red

const STAFF_IDLE_MS = 10 * 60 * 1000
// La pantalla de caja queda abierta durante el turno (la usan varios); igual se
// corta tras 90 min sin uso y a las 12 h. Los cambios de precio piden la clave siempre.
const CAJA_IDLE_MS = 90 * 60 * 1000
const idleFor = (device) => (device?.kind === "caja" ? CAJA_IDLE_MS : STAFF_IDLE_MS)
const STAFF_MAX_MS = 12 * 60 * 60 * 1000
const MAX_PIN_ATTEMPTS = 5
const PIN_LOCK_MS = 15 * 60 * 1000

// Quién puede usar un equipo del local y qué módulo necesita
const DEVICE_ROLES = { camarero: "sala", caja: "sala", cocina: "cocina", barra: "cocina", encargado: null, admin: null }
const ROLES_WHEN_CLOSED = ["encargado", "admin"]
// En el equipo de caja entran solo Caja y el dueño; Caja no entra en las tablets de sala
const CAJA_LOGIN_ROLES = ["caja", "admin"]
const canUseDevice = (device, role) => (device?.kind === "caja" ? CAJA_LOGIN_ROLES.includes(role) : role !== "caja")
// Quién puede firmar desde la caja (cargar o mover a su nombre con su clave)
const SIGNER_ROLES = ["camarero", "encargado", "caja", "admin"]

// ─── Código de emparejamiento ────────────────────────────────────────────────
// Se guarda solo su HMAC (con el pepper del servidor): con la base filtrada no
// se pueden probar los 10⁶ códigos sin además tener el pepper.
const pairingHash = (code) =>
    crypto.createHmac("sha256", String(process.env.ADMIN_SIGN_PEPPER)).update(`device-pair:${code}`).digest("hex")
const sha256 = (value) => crypto.createHash("sha256").update(value).digest("hex")

// Freno global: aunque un atacante reparta los intentos entre mil IPs, a los 30
// códigos errados en 15 min se pausa TODO emparejamiento. Con 10⁶ códigos
// posibles y 10 min de vida, la chance de acertar uno queda en ~0,003 %.
const PAIR_FAIL_WINDOW_MS = 15 * 60 * 1000
const PAIR_FAIL_MAX = 30
let pairFails = []
const pairingLocked = () => {
    const since = Date.now() - PAIR_FAIL_WINDOW_MS
    pairFails = pairFails.filter((t) => t > since)
    return pairFails.length >= PAIR_FAIL_MAX
}

// ─── Límites por IP ──────────────────────────────────────────────────────────
const limiter = (limit, windowMs) => rateLimit({
    windowMs, limit, standardHeaders: "draft-8", legacyHeaders: false, keyGenerator: clientKey,
    message: { code: "TOO_MANY_REQUESTS" },
})
const pairLimiter = limiter(10, 15 * 60 * 1000)
const staffLoginLimiter = limiter(30, 15 * 60 * 1000)
const deviceLimiter = limiter(600, 60 * 1000) // un salón con varias tablets detrás de la misma wifi

// ─── Anti-replay ─────────────────────────────────────────────────────────────
// Un nonce usado no se acepta de nuevo mientras su hora siga dentro de la
// ventana. Pasada la ventana, el pedido ya se rechaza por la hora.
// TODO (Angus): con más de una instancia en Render, pasar esto a Redis (Key Value).
const seenNonces = new Map()
const rememberNonce = (key) => {
    const now = Date.now()
    if (seenNonces.size >= NONCE_MAX) for (const [k, exp] of seenNonces) if (exp <= now) seenNonces.delete(k)
    if (seenNonces.size >= NONCE_MAX) return false // lleno de nonces vigentes: algo raro, fail closed
    if (seenNonces.has(key) && seenNonces.get(key) > now) return false
    seenNonces.set(key, now + NONCE_TTL_MS)
    return true
}
setInterval(() => {
    const now = Date.now()
    for (const [k, exp] of seenNonces) if (exp <= now) seenNonces.delete(k)
}, 60 * 1000).unref()

// Llaves públicas ya parseadas (createPublicKey valida que el punto esté en la curva)
const keyCache = new Map()
const publicKeyOf = (deviceId, jwk) => {
    const hit = keyCache.get(deviceId)
    if (hit) return hit
    const key = crypto.createPublicKey({ key: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, format: "jwk" })
    if (keyCache.size > 500) keyCache.clear()
    keyCache.set(deviceId, key)
    return key
}
const forgetKey = (deviceId) => keyCache.delete(String(deviceId))

const clearDeviceCookie = (res) => res.clearCookie(DEVICE_COOKIE, COOKIE)
const deny = (res, status, code) => res.status(status).json({ code })

// ═════════════════════════════════════════════════════════════════════════════
//  Middleware: equipo emparejado + pedido firmado
// ═════════════════════════════════════════════════════════════════════════════
// Versión mínima de la app del local (app web instalada en cada equipo).
// Cada build manda su número en X-App-Build (AAAAMMDDHHmm). Si un cambio del back
// no funciona con versiones viejas, se carga MIN_APP_BUILD en Render y los equipos
// con una versión anterior reciben 426: la app muestra "Tenés que actualizar".
// Sin MIN_APP_BUILD no se exige nada (así un deploy del back no bloquea a nadie).
const APP_BUILD_RE = /^\d{12}$/
const minAppBuild = () => (APP_BUILD_RE.test(process.env.MIN_APP_BUILD || "") ? process.env.MIN_APP_BUILD : null)
function appOutdated(req) {
    const min = minAppBuild()
    if (!min) return false
    const build = String(req.get("x-app-build") || "")
    return !APP_BUILD_RE.test(build) || build < min // mismo largo: comparar como texto = comparar números
}

async function deviceAuth(req, res, next) {
    res.set("Cache-Control", "no-store")
    if (appOutdated(req)) return res.status(426).json({ code: "APP_OUTDATED" })
    const cred = req.cookies?.[DEVICE_COOKIE]
    if (typeof cred !== "string" || cred.length !== 43 || !B64URL.test(cred)) {
        // Diagnóstico sin secretos: el navegador no mandó la cookie del equipo
        console.warn(`Equipo no reconocido 🟠 sin cookie del equipo · ${req.method} ${req.originalUrl}`)
        return res.status(401).json({ code: "DEVICE_NOT_PAIRED", reason: "NO_COOKIE" })
    }

    const ts = String(req.get("x-device-ts") || "")
    const nonce = String(req.get("x-device-nonce") || "")
    const sig = String(req.get("x-device-sig") || "")
    if (!/^\d{13}$/.test(ts) || Math.abs(Date.now() - Number(ts)) > CLOCK_SKEW_MS) return deny(res, 401, "DEVICE_CLOCK")
    if (nonce.length < 22 || nonce.length > 64 || !B64URL.test(nonce)) return deny(res, 401, "DEVICE_SIGNATURE")
    if (sig.length !== 86 || !B64URL.test(sig)) return deny(res, 401, "DEVICE_SIGNATURE")

    try {
        const device = await Device.findOne({ credHash: sha256(cred), status: "active" })
            .select("tenantId branchId name kind personal lastSeenAt +publicKeyJwk +staffSession").lean()
        if (!device) {
            // La cookie llegó pero no es de ningún equipo activo (revocado, borrado o de otra base)
            const known = await Device.findOne({ credHash: sha256(cred) }).select("status").lean()
            console.warn(`Equipo no reconocido 🟠 cookie que no coincide con un equipo activo (${known ? known.status : "no existe en la base"})`)
            clearDeviceCookie(res)
            return res.status(401).json({ code: "DEVICE_NOT_PAIRED", reason: known ? "REVOKED" : "UNKNOWN_CREDENTIAL" })
        }

        // La firma cubre método, ruta (con query), hora, nonce y el body exacto
        const message = [req.method, req.originalUrl, ts, nonce, sha256(req.rawBody || Buffer.alloc(0))].join("\n")
        let valid = false
        try {
            valid = crypto.verify("sha256", Buffer.from(message), { key: publicKeyOf(String(device._id), device.publicKeyJwk), dsaEncoding: "ieee-p1363" }, Buffer.from(sig, "base64url"))
        } catch { valid = false }
        if (!valid) {
            // Credencial correcta y firma mala = alguien copió la cookie sin la llave
            console.warn(`Firma de equipo inválida 🟠 device=${device._id}`)
            return deny(res, 401, "DEVICE_SIGNATURE")
        }
        if (!rememberNonce(`${device._id}:${nonce}`)) return deny(res, 401, "DEVICE_REPLAY")

        // Operación hecha sin internet que sube ahora: hora en que pasó y número correlativo
        // del equipo. La firma del pedido es de ahora (no se afloja la ventana de la hora).
        const offline = offlineFrom(req)
        if (offline === false) return deny(res, 400, "OFFLINE_INVALID")
        if (offline?.tooOld) return deny(res, 409, "OFFLINE_TOO_OLD")
        if (offline) req.offline = offline

        const [tenant, branch] = await Promise.all([
            Tenant.findById(device.tenantId).select("name status modules").lean(),
            Branch.findOne({ _id: device.branchId, tenantId: device.tenantId }).select("name status physicallyClosed timezone").lean(),
        ])
        if (!tenant || tenant.status !== "active") return deny(res, 403, "RESTAURANT_DISABLED")
        if (!branch || branch.status !== "active") return deny(res, 403, "BRANCH_INACTIVE")

        if (!device.lastSeenAt || Date.now() - new Date(device.lastSeenAt) > SEEN_EVERY_MS) {
            Device.updateOne({ _id: device._id }, { $set: { lastSeenAt: new Date() } }).catch(() => {})
        }
        req.device = device
        req.restaurant = tenant
        req.branch = branch
        if (req.offline) await trackOfflineSeq(req)
        next()
    } catch (error) {
        console.error("deviceAuth 🔴", error?.message)
        return deny(res, 500, "INTERNAL_ERROR")
    }
}

// ─── Operaciones sin internet ────────────────────────────────────────────────
// X-Offline-At: cuándo pasó (ms). Se acepta solo dentro de las últimas 12 h y
// hasta 2 min "en el futuro" (relojes desfasados). X-Offline-Seq: número
// correlativo del equipo. Devuelve null (no es offline), false (mal formado) o
// { at, seq } / { tooOld: true }.
const OFFLINE_MAX_AGE_MS = 12 * 60 * 60 * 1000
const OFFLINE_SKEW_MS = 2 * 60 * 1000
function offlineFrom(req) {
    const at = req.get("x-offline-at")
    const seq = req.get("x-offline-seq")
    if (at === undefined && seq === undefined) return null
    if (!/^\d{13}$/.test(String(at)) || !/^\d{1,9}$/.test(String(seq)) || Number(seq) < 1) return false
    const t = Number(at)
    if (t > Date.now() + OFFLINE_SKEW_MS || t < Date.now() - OFFLINE_MAX_AGE_MS) return { tooOld: true }
    return { at: new Date(Math.min(t, Date.now())), seq: Number(seq) }
}

// Número de operación del equipo: si salta (faltan números) o vuelve a 1 (se borraron
// los datos del equipo), queda un conflicto para que el encargado lo revise.
async function trackOfflineSeq(req) {
    const seq = req.offline.seq
    try {
        const prev = await Device.findOneAndUpdate(
            { _id: req.device._id, $or: [{ opSeq: { $lt: seq } }, { opSeq: null }] },
            { $set: { opSeq: seq } },
            { returnDocument: "before" }
        ).select("opSeq").lean()
        const last = prev?.opSeq || 0
        if (prev && last > 0 && seq > last + 1) {
            const missing = seq - last - 1
            await recordConflict(req, {
                kind: "seq_gap", clientOpId: `gap:${req.device._id}:${last}:${seq}`,
                summary: `Faltan ${missing} ${missing === 1 ? "operación" : "operaciones"} de ${req.device.name} (de la ${last + 1} a la ${seq - 1}): pudieron borrarse antes de subir.`,
            })
        }
        if (!prev && seq === 1) {
            // Empezó de nuevo desde 1 y el servidor ya tenía números más altos: se borraron sus datos
            const cur = await Device.findOneAndUpdate({ _id: req.device._id, opSeq: { $gt: 1 } }, { $set: { opSeq: 1 } }, { returnDocument: "before" }).select("opSeq").lean()
            if (cur) await recordConflict(req, {
                kind: "seq_gap", clientOpId: `reset:${req.device._id}:${cur.opSeq}`,
                summary: `${req.device.name} empezó su numeración de nuevo (iba por la ${cur.opSeq}): se borraron los datos del equipo y pudo perderse algo que no había subido.`,
            })
        }
    } catch (error) {
        console.error("Secuencia sin internet 🔴", error?.message)
    }
}

const endStaffSession = (device) =>
    Device.updateOne({ _id: device._id }, { $set: { staffSession: null } })

// Middleware: hay un empleado dentro de este equipo y todavía puede estar.
// opts.offShiftOk: la ruta se puede usar fuera del turno (ver su horario)
const requireStaff = (roles, opts = {}) => async (req, res, next) => {
    const s = req.device.staffSession
    if (!s?.employeeId) return deny(res, 401, "STAFF_LOGIN_REQUIRED")
    const now = Date.now()
    try {
        if (now > new Date(s.expiresAt).getTime() || now - new Date(s.lastActivityAt).getTime() > idleFor(req.device)) {
            await endStaffSession(req.device)
            return deny(res, 401, "STAFF_SESSION_EXPIRED")
        }
        const emp = await Employee.findOne({ _id: s.employeeId, tenantId: req.device.tenantId, active: true })
            .select("name role branchIds").lean()
        const branchOk = emp && (emp.role === "admin" || (emp.branchIds || []).some((b) => String(b) === String(req.device.branchId)))
        if (!emp || !branchOk || !(emp.role in DEVICE_ROLES) || !canUseDevice(req.device, emp.role)) {
            await endStaffSession(req.device)
            return deny(res, 401, "STAFF_SESSION_EXPIRED")
        }
        if (req.branch.physicallyClosed && !ROLES_WHEN_CLOSED.includes(emp.role)) {
            await endStaffSession(req.device)
            return deny(res, 403, "BRANCH_CLOSED")
        }
        if (roles && !roles.includes(emp.role)) return deny(res, 403, "FORBIDDEN")
        // Fuera de su turno (y sin la entrada fichada) solo ve su horario
        const access = await schedule().shiftAccess({ tenantId: req.device.tenantId, branchId: req.device.branchId, tz: req.branch.timezone }, emp)
        if (!access.ok && !opts.offShiftOk) return res.status(403).json({ code: "OFF_SHIFT", next: access.next || null })
        if (req.method !== "GET") markActivity(req.device.tenantId, emp._id)

        // Actividad: solo si la sesión sigue siendo la misma (no pisa un cambio de usuario)
        Device.updateOne(
            { _id: req.device._id, "staffSession.employeeId": s.employeeId },
            { $set: { "staffSession.lastActivityAt": new Date() } }
        ).catch(() => {})
        req.staff = { id: String(emp._id), name: emp.name, role: emp.role, offShift: !access.ok }
        next()
    } catch (error) {
        console.error("requireStaff 🔴", error?.message)
        return deny(res, 500, "INTERNAL_ERROR")
    }
}

// Clave del empleado con el intento reservado ANTES de verificar (mismo patrón
// que la firma del dueño): 5 fallos → 423 por 15 min. La usan la entrada al
// equipo y las acciones con plata (cobrar, anular). Devuelve { ok, employee }
// o { ok: false, status, body } listo para responder.
async function checkEmployeePin(employeeId, tenantId, pin) {
    const now = new Date()
    await Employee.updateOne({ _id: employeeId, tenantId, pinLockedUntil: { $ne: null, $lte: now } }, { $set: { pinFailedCount: 0, pinLockedUntil: null } })
    const slot = await Employee.findOneAndUpdate(
        { _id: employeeId, tenantId, active: true, pinFailedCount: { $lt: MAX_PIN_ATTEMPTS }, $or: [{ pinLockedUntil: null }, { pinLockedUntil: { $lte: now } }] },
        { $inc: { pinFailedCount: 1 } },
        { returnDocument: "after" }
    ).select("+signPinHash pinFailedCount name role").lean()

    if (!slot) {
        const cur = await Employee.findOne({ _id: employeeId, tenantId }).select("pinLockedUntil").lean()
        const left = cur?.pinLockedUntil ? Math.max(1, Math.ceil((new Date(cur.pinLockedUntil) - now) / 60000)) : 15
        return { ok: false, status: 423, body: { code: "PIN_LOCKED", retryAfterMinutes: left } }
    }
    const ok = slot.signPinHash ? await verifyPinHash(pin, slot.signPinHash, EMPLOYEE_PIN_REGEX) : false
    if (!ok) {
        if (slot.pinFailedCount >= MAX_PIN_ATTEMPTS) {
            await Employee.updateOne({ _id: employeeId }, { $set: { pinLockedUntil: new Date(Date.now() + PIN_LOCK_MS) } })
            return { ok: false, status: 423, body: { code: "PIN_LOCKED", retryAfterMinutes: PIN_LOCK_MS / 60000 } }
        }
        return { ok: false, status: 401, body: { code: "PIN_INVALID", remaining: MAX_PIN_ATTEMPTS - slot.pinFailedCount } }
    }
    await Employee.updateOne({ _id: employeeId }, { $set: { pinFailedCount: 0, pinLockedUntil: null } })
    return { ok: true, employee: slot }
}

const badRequest = (res) => res.status(400).json({ code: "VALIDATION_ERROR" })

// Empleados del local que pueden firmar desde la caja (nombre y rol, nada más)
async function signersForDevice(req) {
    const list = await Employee.find({
        tenantId: req.device.tenantId, active: true, role: { $in: SIGNER_ROLES },
        $or: [{ role: "admin" }, { branchIds: req.device.branchId }],
    }).select("name role").sort({ role: 1, name: 1 }).limit(200).lean()
    return list.map((e) => ({ id: String(e._id), name: e.name, role: e.role }))
}

// Firma de otra persona desde la caja (por ejemplo, un camarero que carga en la
// pantalla abierta): el empleado tiene que ser de este local, de sala, y su
// clave pasa por el mismo bloqueo atómico. Devuelve { ok, who } o el error listo.
async function checkSigner(req, employeeId, pin) {
    if (typeof employeeId !== "string" || !OBJECT_ID.test(employeeId)) return { ok: false, status: 400, body: { code: "VALIDATION_ERROR" } }
    const emp = await Employee.findOne({
        _id: employeeId, tenantId: req.device.tenantId, active: true, role: { $in: SIGNER_ROLES },
        $or: [{ role: "admin" }, { branchIds: req.device.branchId }],
    }).select("_id").lean()
    if (!emp) return { ok: false, status: 401, body: { code: "PIN_INVALID" } }
    const check = await checkEmployeePin(employeeId, req.device.tenantId, pin)
    if (!check.ok) return check
    return { ok: true, who: { id: String(check.employee._id), name: check.employee.name }, role: check.employee.role }
}

// Empleados que pueden entrar en este equipo (sin datos de más)
async function staffForDevice(req) {
    const branchId = req.device.branchId
    const list = await Employee.find({
        tenantId: req.device.tenantId,
        active: true,
        role: { $in: Object.keys(DEVICE_ROLES) },
        $or: [{ role: "admin" }, { branchIds: branchId }],
    }).select("name role pinLockedUntil").sort({ role: 1, name: 1 }).limit(200).lean()

    const modules = req.restaurant.modules || []
    return list
        .filter((e) => !DEVICE_ROLES[e.role] || modules.includes(DEVICE_ROLES[e.role]))
        .filter((e) => !req.branch.physicallyClosed || ROLES_WHEN_CLOSED.includes(e.role))
        .filter((e) => canUseDevice(req.device, e.role))
        .map((e) => ({
            id: String(e._id), name: e.name, role: e.role,
            locked: !!(e.pinLockedUntil && new Date(e.pinLockedUntil) > new Date()),
        }))
}

// ═════════════════════════════════════════════════════════════════════════════
//  Emparejar (público, con límite por IP y freno global)
// ═════════════════════════════════════════════════════════════════════════════
const b64Coord = z.string().length(43).regex(B64URL)
const pairSchema = z.strictObject({
    code: z.string().regex(/^\d{6}$/),
    publicKey: z.strictObject({ kty: z.literal("EC"), crv: z.literal("P-256"), x: b64Coord, y: b64Coord }),
})

deviceRouter.post("/device/pair", pairLimiter, async (req, res) => {
    res.set("Cache-Control", "no-store")
    const parsed = pairSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res)
    if (pairingLocked()) return deny(res, 423, "PAIRING_LOCKED")

    const { code, publicKey } = parsed.data
    try {
        crypto.createPublicKey({ key: publicKey, format: "jwk" }) // punto válido sobre P-256
    } catch {
        return badRequest(res)
    }

    try {
        const cred = crypto.randomBytes(32).toString("base64url") // 43 caracteres
        const now = new Date()
        // Atómico: el código vale una sola vez aunque lleguen dos pedidos juntos
        const device = await Device.findOneAndUpdate(
            { pairingCodeHash: pairingHash(code), status: "pending", pairingExpiresAt: { $gt: now } },
            {
                $set: {
                    status: "active", credHash: sha256(cred), publicKeyJwk: publicKey, pairedAt: now, lastSeenAt: now,
                    userAgent: String(req.get("user-agent") || "").slice(0, 200), pairingExpiresAt: null,
                },
                $unset: { pairingCodeHash: 1 },
            },
            { returnDocument: "after" }
        ).select("_id tenantId branchId").lean()

        if (!device) {
            pairFails.push(Date.now())
            return deny(res, 401, "PAIRING_INVALID") // mismo código para vencido, usado o inexistente
        }
        const branch = await Branch.findOne({ _id: device.branchId, tenantId: device.tenantId, status: "active" }).select("_id").lean()
        if (!branch) {
            await Device.updateOne({ _id: device._id }, { $set: { status: "revoked", revokedAt: now }, $unset: { credHash: 1 } })
            return deny(res, 401, "PAIRING_INVALID")
        }
        res.cookie(DEVICE_COOKIE, cred, { ...COOKIE, maxAge: COOKIE_MAX_AGE })
        return res.status(201).json({ ok: true })
    } catch (error) {
        console.error("Device pair 🔴", error?.message)
        return deny(res, 500, "INTERNAL_ERROR")
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Estado del equipo (pantalla de inicio de /local)
// ═════════════════════════════════════════════════════════════════════════════
deviceRouter.get("/device/me", deviceLimiter, deviceAuth, async (req, res) => {
    try {
        const s = req.device.staffSession
        let current = null
        if (s?.employeeId && Date.now() <= new Date(s.expiresAt).getTime() && Date.now() - new Date(s.lastActivityAt).getTime() <= idleFor(req.device)) {
            const emp = await Employee.findOne({ _id: s.employeeId, tenantId: req.device.tenantId, active: true }).select("name role").lean()
            if (emp && canUseDevice(req.device, emp.role) && (!req.branch.physicallyClosed || ROLES_WHEN_CLOSED.includes(emp.role))) {
                const access = await schedule().shiftAccess({ tenantId: req.device.tenantId, branchId: req.device.branchId, tz: req.branch.timezone }, emp)
                current = { id: String(emp._id), name: emp.name, role: emp.role, idleMinutes: idleFor(req.device) / 60000, offShift: !access.ok, nextShift: access.next || null }
            }
        }
        // Horarios y fichaje: si se ficha en este local y si Caja / Encargado gestionan horarios acá
        const tenantCfg = await Tenant.findById(req.device.tenantId).select("scheduling tasks cash").lean()
        const sched = tenantCfg?.scheduling || {}
        const tasksCfg = tenantCfg?.tasks || {}
        const cashCfg = tenantCfg?.cash || {}
        const schedOn = sched.enabled === true
        const clockOn = schedOn && sched.clock?.enabled === true
        const clockStaff = clockOn ? await Employee.find({
            tenantId: req.device.tenantId, active: true, role: { $in: SCHEDULE_ROLES }, branchIds: req.device.branchId,
        }).select("name role pinLockedUntil").sort({ role: 1, name: 1 }).limit(300).lean() : []
        return res.status(200).json({
            device: { name: req.device.name, kind: req.device.kind || "sala", personal: !!req.device.personal },
            scheduling: {
                enabled: schedOn,
                clock: clockOn,
                fixedOnly: clockOn && sched.clock?.fixedOnly === true,
                managersHere: schedOn && sched.managers === "admin_encargado" && (sched.managerBranchIds || []).some((b) => String(b) === String(req.device.branchId)),
            },
            // Tareas: si Caja / Encargado pueden crearlas en este local
            tasks: { managersHere: tasksCfg.managers === "admin_encargado" && (tasksCfg.managerBranchIds || []).some((b) => String(b) === String(req.device.branchId)) },
            // Caja: si Caja / Encargado hacen el arqueo acá y si quien está tiene clave de balances
            cash: {
                managersHere: cashCfg.managers === "admin_encargado" && (cashCfg.managerBranchIds || []).some((b) => String(b) === String(req.device.branchId)),
                viewer: !!current && (cashCfg.balanceViewerIds || []).some((id) => String(id) === current.id),
            },
            // Quiénes pueden fichar en este local (nombre y rol, nada más)
            clockStaff: clockStaff.map((e) => ({ id: String(e._id), name: e.name, role: e.role, locked: !!(e.pinLockedUntil && new Date(e.pinLockedUntil) > new Date()) })),
            restaurant: { name: req.restaurant.name },
            branch: { name: req.branch.name, timezone: req.branch.timezone, physicallyClosed: req.branch.physicallyClosed === true },
            staff: await staffForDevice(req),
            // En caja: quiénes pueden firmar lo que cargan o mueven desde esta pantalla
            signers: req.device.kind === "caja" ? await signersForDevice(req) : [],
            current,
        })
    } catch (error) {
        console.error("Device me 🔴", error?.message)
        return deny(res, 500, "INTERNAL_ERROR")
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Entrada del empleado: nombre (de la lista) + signPin
// ═════════════════════════════════════════════════════════════════════════════
const staffLoginSchema = z.strictObject({
    employeeId: z.string().regex(OBJECT_ID),
    pin: z.string().regex(EMPLOYEE_PIN_REGEX),
})

deviceRouter.post("/device/staff/login", staffLoginLimiter, deviceAuth, async (req, res) => {
    const parsed = staffLoginSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res)
    const { employeeId, pin } = parsed.data
    const { tenantId, branchId } = req.device
    const now = new Date()

    try {
        const base = await Employee.findOne({
            _id: employeeId, tenantId, active: true, role: { $in: Object.keys(DEVICE_ROLES) },
            $or: [{ role: "admin" }, { branchIds: branchId }],
        }).select("role").lean()
        // Mismo código si no existe, es de otro local o no puede usar equipos
        if (!base || !canUseDevice(req.device, base.role)) return deny(res, 401, "PIN_INVALID")
        const needed = DEVICE_ROLES[base.role]
        if (needed && !(req.restaurant.modules || []).includes(needed)) return deny(res, 401, "PIN_INVALID")
        if (req.branch.physicallyClosed && !ROLES_WHEN_CLOSED.includes(base.role)) return deny(res, 403, "BRANCH_CLOSED")

        const check = await checkEmployeePin(employeeId, tenantId, pin)
        if (!check.ok) return res.status(check.status).json(check.body)
        const slot = check.employee
        await Device.updateOne(
            { _id: req.device._id, status: "active" },
            { $set: { staffSession: { employeeId: slot._id, startedAt: now, lastActivityAt: now, expiresAt: new Date(now.getTime() + STAFF_MAX_MS) } } }
        )
        // Fuera de su turno entra igual, pero solo para ver su horario y fichar
        const access = await schedule().shiftAccess({ tenantId, branchId, tz: req.branch.timezone }, slot)
        return res.status(200).json({ current: { id: String(slot._id), name: slot.name, role: slot.role, idleMinutes: idleFor(req.device) / 60000, offShift: !access.ok, nextShift: access.next || null } })
    } catch (error) {
        console.error("Device staff login 🔴", error?.message)
        return deny(res, 500, "INTERNAL_ERROR")
    }
})

deviceRouter.post("/device/staff/logout", deviceLimiter, deviceAuth, async (req, res) => {
    try {
        await endStaffSession(req.device)
        return res.status(200).json({ ok: true })
    } catch (error) {
        console.error("Device staff logout 🔴", error?.message)
        return deny(res, 500, "INTERNAL_ERROR")
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Plano del local (solo lectura en el equipo)
// ═════════════════════════════════════════════════════════════════════════════
deviceRouter.get("/device/floor-plan", deviceLimiter, deviceAuth, requireStaff(["camarero", "encargado", "admin"]), async (req, res) => {
    try {
        const plan = await FloorPlan.findOne({ tenantId: req.device.tenantId, branchId: req.device.branchId }).select("floors version updatedAt").lean()
        return res.status(200).json({ floors: plan?.floors || [], version: plan?.version || 0 })
    } catch (error) {
        console.error("Device floor plan 🔴", error?.message)
        return deny(res, 500, "INTERNAL_ERROR")
    }
})

// El propio equipo se desvincula (por ejemplo, se va a usar para otra cosa)
deviceRouter.post("/device/forget", deviceLimiter, deviceAuth, async (req, res) => {
    try {
        await Device.updateOne(
            { _id: req.device._id },
            { $set: { status: "revoked", revokedAt: new Date(), staffSession: null }, $unset: { credHash: 1, publicKeyJwk: 1 } }
        )
        forgetKey(req.device._id)
        clearDeviceCookie(res)
        return res.status(200).json({ ok: true })
    } catch (error) {
        console.error("Device forget 🔴", error?.message)
        return deny(res, 500, "INTERNAL_ERROR")
    }
})

module.exports = deviceRouter
module.exports.pairingHash = pairingHash
module.exports.forgetKey = forgetKey
module.exports.STAFF_IDLE_MS = STAFF_IDLE_MS
module.exports.ONLINE_MS = ONLINE_MS
// Para tableRouter (mesas y comandas): mismas guardas del equipo
module.exports.deviceAuth = deviceAuth
module.exports.requireStaff = requireStaff
module.exports.deviceLimiter = deviceLimiter
module.exports.checkEmployeePin = checkEmployeePin
module.exports.checkSigner = checkSigner