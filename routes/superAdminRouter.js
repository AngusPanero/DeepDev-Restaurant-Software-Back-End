// ─────────────────────────────────────────────────────────────────────────────
// Panel de DeepDev (superadmin) de ESTA instalación. Un solo restaurante por
// instalación: el superadmin lo da de alta una vez, define lo que compró
// (producto, módulos y cantidad de locales), crea la cuenta del dueño y vigila
// que todo funcione. Los locales, impresoras y empleados los maneja el dueño.
//
// Todas las rutas:   adminMiddleware → onlySuperadmin
//   - adminMiddleware: token verificado con checkRevoked; sin sesión suma strike
//     a la IP y un usuario logueado que no es admin suma strikes hasta el ban.
//   - onlySuperadmin: además de la claim admin, el rol superadmin.
// Las que cambian algo suman:  requireFreshAdmin → requireSignature("restaurante")
//   - claims leídas de Firebase en el momento + clave de FIRMA + auditoría.
//
// Nada se toma crudo del body: esquemas zod estrictos (campos de más → 400).
// El monitoreo devuelve datos ya resumidos y enmascarados: el detalle completo
// queda solo en la base y en los logs del servidor.
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const crypto = require("crypto")
const mongoose = require("mongoose")
const { z } = require("zod")
const superAdminRouter = express.Router()

const auth = require("../config/firebase")
const Tenant = require("../models/TenantSchema")
const Branch = require("../models/BranchSchema")
const Employee = require("../models/EmployeeSchema")
const Audit = require("../models/AuditSchema")
const SecurityIncident = require("../models/SecurityIncidentSchema")
const ConfigAudit = require("../models/ConfigAudit")
const Printer = require("../models/PrinterSchema")
const { PRODUCTS, MODULES, COUNTRIES, CURRENCY_BY_COUNTRY, MAX_BRANCHES, serverCurrency } = Tenant
const { LANGUAGES, isValidTimeZone } = Branch

const adminMiddleware = require("../middleware/adminMiddleware")
const requireFreshAdmin = require("../middleware/requireFreshAdmin")
const { requireSignature, audit } = require("../middleware/requireSignature")
const verifyToken = require("../middleware/authMiddleware")
const { sendPasswordResetEmail, pickLanguage, checkMail, isFirebaseLimit } = require("./contactRouter")

const esProduccion = process.env.NODE_ENV === "production"
const SECTION = "restaurante"
const MAIL_LANG_BY_COUNTRY = { ES: "es-ES", CH: "de-CH", AR: "es-AR" }

// ─── Guardas ──────────────────────────────────────────────────────────────────
const onlySuperadmin = (req, res, next) => {
    if (verifyToken.roleOf(req.user) === "superadmin") return next()
    console.warn(`SUPERADMIN_DENIED 🔴 uid=${req.user?.uid} ${req.method} ${req.originalUrl}`)
    return res.status(403).json({ code: "FORBIDDEN" })
}
const readGuards = [adminMiddleware, onlySuperadmin]
const writeGuards = [adminMiddleware, onlySuperadmin, requireFreshAdmin, requireSignature(SECTION)]

// ─── Enmascarado (lo único que sale hacia el panel) ───────────────────────────
const maskEmail = (email) => {
    if (typeof email !== "string" || !email.includes("@")) return null
    const [user, domain] = email.split("@")
    return `${user.slice(0, 2)}***@${domain}`
}
const maskIp = (ip) => {
    if (typeof ip !== "string" || !ip) return null
    if (ip.includes(".")) return ip.split(".").slice(0, 2).join(".") + ".x.x"
    return ip.split(":").slice(0, 2).join(":") + ":…"
}
// Textos libres de auditoría: cualquier mail que aparezca adentro se enmascara
const maskText = (text, max = 160) =>
    typeof text === "string" ? text.slice(0, max).replace(/[^\s@]+@[^\s@]+\.[^\s@]+/g, (m) => maskEmail(m)) : null
const dateOf = (doc) => doc?.detectedAt || doc?.createdAt || (doc?._id?.getTimestamp ? doc._id.getTimestamp() : null)

// ─── Esquemas ─────────────────────────────────────────────────────────────────
const line = (min, max) =>
    z.string().trim().min(min).max(max).refine((v) => !/[\u0000-\u001F\u007F]/.test(v), "Caracteres inválidos")
const emailField = z.string().trim().toLowerCase().max(254).regex(/^[^\s@]+@[^\s@]+\.[^\s@]+$/, "Email inválido")
const modulesField = z.array(z.enum(MODULES)).max(MODULES.length)
const maxBranchesField = z.number().int().min(1).max(MAX_BRANCHES)

const createSchema = z.strictObject({
    restaurant: z.strictObject({
        name:         line(2, 120),
        legalName:    line(2, 160).optional(),
        country:      z.enum(COUNTRIES),
        contactEmail: emailField,
        product:      z.enum(PRODUCTS),
        modules:      modulesField.optional(),
        maxBranches:  maxBranchesField,
    }),
    // Primer local: después el dueño crea el resto desde su perfil, hasta maxBranches
    branch: z.strictObject({
        name:    line(2, 120),
        address: z.strictObject({ street: line(2, 160), city: line(2, 80), postalCode: line(2, 12).optional() }),
        timezone:  z.string().max(64).refine(isValidTimeZone, "Zona horaria inválida"),
        languages: z.array(z.enum(LANGUAGES)).min(1).max(LANGUAGES.length).optional(),
    }),
    owner: z.strictObject({ name: line(2, 80), email: emailField }),
})

const patchSchema = z
    .strictObject({
        name:           line(2, 120).optional(),
        legalName:      line(2, 160).nullable().optional(),
        product:        z.enum(PRODUCTS).optional(),
        modules:        modulesField.optional(),
        maxBranches:    maxBranchesField.optional(),
        status:         z.enum(["active", "disabled"]).optional(),
        disabledReason: line(3, 200).optional(),
    })
    .refine((v) => Object.keys(v).length > 0, "Sin cambios")
    .refine((v) => v.status !== "disabled" || !!v.disabledReason, { message: "Falta el motivo", path: ["disabledReason"] })

const badRequest = (res, error) =>
    res.status(400).json({
        code: "VALIDATION_ERROR",
        fields: error.issues.slice(0, 10).map((i) => ({ path: i.path.join("."), message: i.message })),
    })

const uniqueList = (list) => (list ? [...new Set(list)] : undefined)

// Motivo legible del error de Firebase o del SMTP para el log (sin el mail ni el link)
const mailFailReason = (err) => `${err?.code || "error"}${/[A-Z_]{6,}/.exec(String(err?.message || ""))?.[0] ? ` (${/[A-Z_]{6,}/.exec(String(err.message))[0]})` : ""}`

// En el alta va en segundo plano (no frena la respuesta)
const sendOwnerAccessMail = (email, country) => {
    sendPasswordResetEmail(email, pickLanguage(MAIL_LANG_BY_COUNTRY[country]))
        .catch((err) => console.error(`Owner access mail failed 🔴 ${mailFailReason(err)}`))
}

const getRestaurant = () => Tenant.findOne({ singleton: "main" }).lean()

// Revoca las sesiones de todas las cuentas del restaurante (dueño, encargados, repartidores)
async function revokeRestaurantSessions(tenantId) {
    const accounts = await Employee.find({ tenantId, firebaseUid: { $ne: null } }).select("firebaseUid").lean()
    const results = await Promise.allSettled(accounts.map((a) => auth.revokeRefreshTokens(a.firebaseUid)))
    const ok = results.filter((r) => r.status === "fulfilled").length
    if (ok < results.length) console.error(`Revocación parcial: ${results.length - ok} fallaron 🔴`)
    return ok
}

// ─── GET /superadmin/restaurant ── estado del restaurante de esta instalación ─
superAdminRouter.get("/superadmin/restaurant", ...readGuards, async (req, res) => {
    try {
        const r = await getRestaurant()
        if (!r) return res.status(200).json({ restaurant: null, currency: serverCurrency() })

        const [branches, employees] = await Promise.all([
            Branch.find({ tenantId: r._id }).select("name address timezone languages status").sort({ createdAt: 1 }).limit(MAX_BRANCHES).lean(),
            // Sin signPinHash (select:false) ni firebaseUid
            Employee.find({ tenantId: r._id }).select("name role branchIds active").sort({ role: 1, name: 1 }).limit(300).lean(),
        ])

        return res.status(200).json({
            currency: serverCurrency(),
            restaurant: {
                name: r.name,
                legalName: r.legalName,
                country: r.country,
                contactEmail: r.contactEmail,
                product: r.product,
                modules: r.modules,
                maxBranches: r.maxBranches,
                branchCount: r.branchCount,
                status: r.status,
                disabledReason: r.disabledReason,
                disabledAt: r.disabledAt,
                createdAt: r.createdAt,
            },
            branches: branches.map((b) => ({
                id: String(b._id), name: b.name, city: b.address?.city || null, street: b.address?.street || null,
                timezone: b.timezone, languages: b.languages, status: b.status,
            })),
            employees: employees.map((e) => ({
                id: String(e._id), name: e.name, role: e.role, branchIds: (e.branchIds || []).map(String), active: e.active,
            })),
        })
    } catch (error) {
        console.error("Superadmin get restaurant 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// ─── POST /superadmin/restaurant ── alta única: restaurante + primer local + dueño
// Si un paso falla se deshace lo anterior en orden inverso.
superAdminRouter.post("/superadmin/restaurant", ...writeGuards, async (req, res) => {
    const parsed = createSchema.safeParse(req.body)
    if (!parsed.success) {
        await audit(req, SECTION, "rejected", "alta: datos inválidos")
        return badRequest(res, parsed.error)
    }
    const { restaurant: r, branch: b, owner } = parsed.data

    // La moneda la fija el servidor (CURRENCY); el país tiene que coincidir
    if (CURRENCY_BY_COUNTRY[r.country] !== serverCurrency()) {
        return res.status(409).json({ code: "COUNTRY_CURRENCY_MISMATCH", currency: serverCurrency() })
    }

    if (await Tenant.exists({ singleton: "main" })) return res.status(409).json({ code: "RESTAURANT_EXISTS" })

    // La cuenta del dueño tiene que ser nueva (nunca se ascienden cuentas existentes)
    try {
        await auth.getUserByEmail(owner.email)
        return res.status(409).json({ code: "OWNER_EMAIL_IN_USE" })
    } catch (error) {
        if (error?.code !== "auth/user-not-found") {
            console.error("Superadmin owner lookup 🔴", error?.code)
            return res.status(500).json({ code: "INTERNAL_ERROR" })
        }
    }

    const createdBy = req.freshAdmin.uid
    let tenant = null, branch = null, ownerUid = null
    try {
        // branchCount arranca en 1: el primer local ocupa un lugar de los comprados
        tenant = await Tenant.create({
            name: r.name, legalName: r.legalName ?? null, country: r.country, contactEmail: r.contactEmail,
            product: r.product, modules: uniqueList(r.modules) || ["sala", "cocina"],
            maxBranches: r.maxBranches, branchCount: 1, createdBy,
        })

        const languages = uniqueList(b.languages) || ["es"]
        branch = await Branch.create({
            tenantId: tenant._id,
            name: b.name,
            address: { street: b.address.street, city: b.address.city, postalCode: b.address.postalCode || null, country: r.country },
            timezone: b.timezone,
            languages,
            defaultLanguage: languages[0],
        })

        // Contraseña al azar que nadie conoce: el dueño elige la suya con el link de Firebase
        const created = await auth.createUser({
            email: owner.email,
            emailVerified: true, // solo quien controla la casilla puede usar el link
            password: crypto.randomBytes(32).toString("base64url"),
            displayName: owner.name,
        })
        ownerUid = created.uid

        await auth.setCustomUserClaims(ownerUid, {
            ...(created.customClaims || {}),
            role: "admin",
            tenantId: String(tenant._id),
            branchIds: [String(branch._id)],
        })

        // El índice "un_solo_dueno" garantiza que no haya otro admin activo
        await Employee.create({
            tenantId: tenant._id, branchIds: [branch._id], name: owner.name, role: "admin", firebaseUid: ownerUid, createdBy,
        })
    } catch (error) {
        console.error("Superadmin create restaurant 🔴", error?.code || error?.name)
        if (ownerUid) await auth.deleteUser(ownerUid).catch((e) => console.error("Rollback deleteUser 🔴", e?.code))
        if (branch) await Branch.deleteOne({ _id: branch._id }).catch((e) => console.error("Rollback branch 🔴", e?.message))
        if (tenant) await Tenant.deleteOne({ _id: tenant._id }).catch((e) => console.error("Rollback tenant 🔴", e?.message))
        await audit(req, SECTION, "error", "alta fallida")

        if (error?.code === 11000) return res.status(409).json({ code: "RESTAURANT_EXISTS" })
        if (error?.code === "auth/email-already-exists") return res.status(409).json({ code: "OWNER_EMAIL_IN_USE" })
        if (error?.name === "ValidationError") return res.status(400).json({ code: "VALIDATION_ERROR" })
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }

    sendOwnerAccessMail(owner.email, r.country)
    await audit(req, SECTION, "ok", `alta restaurante (${r.maxBranches} local/es) · dueño ${maskEmail(owner.email)}`)
    return res.status(201).json({ ok: true })
})

// ─── PATCH /superadmin/restaurant ── producto, módulos, locales, estado ───────
superAdminRouter.patch("/superadmin/restaurant", ...writeGuards, async (req, res) => {
    const parsed = patchSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const d = parsed.data

    const set = {}
    for (const key of ["name", "legalName", "product", "maxBranches"]) if (d[key] !== undefined) set[key] = d[key]
    if (d.modules) set.modules = uniqueList(d.modules)
    if (d.status === "disabled") Object.assign(set, { status: "disabled", disabledReason: d.disabledReason, disabledAt: new Date() })
    if (d.status === "active") Object.assign(set, { status: "active", disabledReason: null, disabledAt: null })

    // Bajar el tope por debajo de los locales que ya existen: no (primero el dueño
    // tiene que dar de baja locales). La condición va en el mismo update: atómico.
    const filter = { singleton: "main" }
    if (set.maxBranches !== undefined) filter.branchCount = { $lte: set.maxBranches }

    try {
        const before = await Tenant.findOneAndUpdate(filter, { $set: set }, { runValidators: true, returnDocument: "before" }).lean()
        if (!before) {
            const exists = await getRestaurant()
            if (!exists) return res.status(404).json({ code: "NOT_FOUND" })
            return res.status(409).json({ code: "BRANCHES_ABOVE_LIMIT", branchCount: exists.branchCount })
        }

        verifyToken.forgetTenant(String(before._id))

        let revoked = 0
        if (set.status === "disabled" && before.status !== "disabled") revoked = await revokeRestaurantSessions(before._id)

        await audit(req, SECTION, "ok", `edición: ${Object.keys(set).filter((k) => k !== "disabledAt").join(", ")}${set.status ? ` → ${set.status}` : ""}`)
        return res.status(200).json({ ok: true, revokedSessions: revoked })
    } catch (error) {
        console.error("Superadmin patch restaurant 🔴", error?.name)
        if (error?.name === "ValidationError") return res.status(400).json({ code: "VALIDATION_ERROR" })
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// ─── POST /superadmin/restaurant/owner/access-mail ── reenviar acceso ─────────
// No cambia nada: claims frescas, sin firma, cooldown de 1 mail por minuto.
superAdminRouter.post("/superadmin/restaurant/owner/access-mail", ...readGuards, requireFreshAdmin, async (req, res) => {
    try {
        const r = await getRestaurant()
        if (!r) return res.status(404).json({ code: "NOT_FOUND" })
        const owner = await Employee.findOne({ tenantId: r._id, role: "admin", active: true, firebaseUid: { $ne: null } }).select("firebaseUid").lean()
        if (!owner) return res.status(404).json({ code: "OWNER_NOT_FOUND" })
        const user = await auth.getUser(owner.firebaseUid)
        if (!user.email) return res.status(404).json({ code: "OWNER_NOT_FOUND" })

        // Acá sí se espera el resultado: es una ruta solo del superadmin (no hay
        // nada que ocultar) y tiene que saber si el mail salió o no.
        const result = await sendPasswordResetEmail(user.email, pickLanguage(MAIL_LANG_BY_COUNTRY[r.country]))
        if (result?.cooldown) return res.status(429).json({ code: "MAIL_COOLDOWN" })
        await audit(req, SECTION, "ok", "reenvío de acceso al dueño")
        return res.status(200).json({ ok: true })
    } catch (error) {
        console.error(`Superadmin owner access mail 🔴 ${mailFailReason(error)}`)
        if (isFirebaseLimit(error)) return res.status(429).json({ code: "FIREBASE_LIMIT" })
        if (typeof error?.code === "string" && /^E[A-Z]+$/.test(error.code)) return res.status(502).json({ code: "MAIL_FAILED", reason: error.code })
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// ─── GET /superadmin/monitor ── salud, seguridad y hardware, sin datos sensibles
const MONITOR_CACHE_MS = 15 * 1000 // evita que recargar el panel golpee la base
let monitorCache = null

const timed = async (fn) => {
    const t = Date.now()
    try { await fn(); return { ok: true, ms: Date.now() - t } } catch { return { ok: false, ms: Date.now() - t } }
}

superAdminRouter.get("/superadmin/monitor", ...readGuards, async (req, res) => {
    if (monitorCache && Date.now() - monitorCache.at < MONITOR_CACHE_MS) return res.status(200).json(monitorCache.data)

    try {
        const since = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000)
        const sinceId = mongoose.Types.ObjectId.createFromTime(Math.floor(since.getTime() / 1000))
        const lockWindow = new Date(Date.now() - 15 * 60 * 1000)

        const [db, firebase, mail, incidents7d, incidents, signatures, loginLocks, pinLocks, ipBlocks, printers, branches] = await Promise.all([
            timed(() => mongoose.connection.db.admin().ping()),
            timed(() => auth.listUsers(1)),
            checkMail(), // conexión real al SMTP (con caché de 5 min); solo el código de error
            SecurityIncident.countDocuments({ _id: { $gte: sinceId } }),
            SecurityIncident.find().sort({ _id: -1 }).limit(10).select("type zone ip actionTaken detectedAt").lean(),
            ConfigAudit.find().sort({ _id: -1 }).limit(15).select("section result summary adminEmail createdAt").lean(),
            Audit.countDocuments({ event: "login-failed", attempts: { $gte: 5 }, lastAttemptAt: { $gte: lockWindow } }),
            Audit.countDocuments({ event: "login-pin-failed", attempts: { $gte: 5 }, lastAttemptAt: { $gte: lockWindow } }),
            Audit.countDocuments({ event: "intrusion-ip", attempts: { $gte: 10 }, lastAttemptAt: { $gte: new Date(Date.now() - 60 * 60 * 1000) } }),
            Printer.find({ status: "active" }).select("branchId name station lastSeenAt lastJobAt failedJobs").sort({ createdAt: 1 }).limit(60).lean(),
            Branch.find().select("name status").lean(),
        ])
        const branchName = new Map(branches.map((b) => [String(b._id), b.name]))
        const OFFLINE_MS = 2 * 60 * 1000 // Server Direct Print consulta cada pocos segundos

        const mem = process.memoryUsage()
        const data = {
            generatedAt: new Date(),
            health: {
                api: { ok: true, uptimeMin: Math.round(process.uptime() / 60), memoryMb: Math.round(mem.rss / 1048576) },
                database: db,
                firebase,
                mail,
                currency: serverCurrency(),
            },
            security: {
                incidentsLast7d: incidents7d,
                activeLoginLocks: loginLocks,
                activeAccessKeyLocks: pinLocks,
                blockedIps: ipBlocks,
                recentIncidents: incidents.map((i) => ({
                    type: i.type, zone: i.zone, action: i.actionTaken, ip: maskIp(i.ip), at: dateOf(i),
                })),
            },
            activity: signatures.map((a) => ({
                section: a.section, result: a.result, summary: maskText(a.summary), by: maskEmail(a.adminEmail), at: dateOf(a),
            })),
            // Impresoras: última consulta de Server Direct Print. Los equipos se suman con su emparejamiento.
            hardware: {
                printers: printers.map((p) => ({
                    name: p.name, station: p.station, branch: branchName.get(String(p.branchId)) || "—",
                    lastSeenAt: p.lastSeenAt, lastJobAt: p.lastJobAt, failedJobs: p.failedJobs,
                    online: !!(p.lastSeenAt && Date.now() - new Date(p.lastSeenAt).getTime() < OFFLINE_MS),
                })),
                devices: [],
                pending: printers.length === 0,
            },
        }
        monitorCache = { at: Date.now(), data }
        return res.status(200).json(data)
    } catch (error) {
        console.error("Superadmin monitor 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

module.exports = superAdminRouter