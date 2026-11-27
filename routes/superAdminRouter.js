// ─────────────────────────────────────────────────────────────────────────────
// Panel de DeepDev (superadmin): restaurantes, locales y cuenta del dueño.
//
// Todas las rutas:   adminMiddleware → onlySuperadmin
//   - adminMiddleware: token verificado con checkRevoked; sin sesión suma strike
//     a la IP y un usuario logueado que no es admin suma strikes hasta el ban.
//   - onlySuperadmin: además de la claim admin, el rol superadmin.
// Las que cambian algo suman:  requireFreshAdmin → requireSignature("restaurantes")
//   - claims leídas de Firebase en el momento + clave de firma + auditoría.
//
// Nada se toma crudo del body: cada ruta valida con un esquema zod estricto
// (campos de más → 400) y arma el documento a mano.
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const crypto = require("crypto")
const { z } = require("zod")
const superAdminRouter = express.Router()

const auth = require("../config/firebase")
const Tenant = require("../models/TenantSchema")
const Branch = require("../models/BranchSchema")
const Employee = require("../models/EmployeeSchema")
const { PLANS, MODULES, COUNTRIES } = Tenant
const { CURRENCIES, LANGUAGES, isValidTimeZone } = Branch

const adminMiddleware = require("../middleware/adminMiddleware")
const requireFreshAdmin = require("../middleware/requireFreshAdmin")
const { requireSignature, audit } = require("../middleware/requireSignature")
const verifyToken = require("../middleware/authMiddleware")
const { sendPasswordResetEmail, pickLanguage } = require("./contactRouter")

const esProduccion = process.env.NODE_ENV === "production"
const SECTION = "restaurantes"
const PAGE_SIZE = 20
const MAX_PAGE = 500
const OBJECT_ID = /^[a-f0-9]{24}$/i

// Idioma del mail al dueño según el país del restaurante
const MAIL_LANG_BY_COUNTRY = { ES: "es-ES", CH: "de-CH", AR: "es-AR" }

// ─── Guardas ──────────────────────────────────────────────────────────────────
// adminMiddleware deja pasar cualquier admin:true; acá se exige además el rol.
const onlySuperadmin = (req, res, next) => {
    if (verifyToken.roleOf(req.user) === "superadmin") return next()
    console.warn(`SUPERADMIN_DENIED 🔴 uid=${req.user?.uid} ${req.method} ${req.originalUrl}`)
    return res.status(403).json({ code: "FORBIDDEN" })
}

const readGuards = [adminMiddleware, onlySuperadmin]
const writeGuards = [adminMiddleware, onlySuperadmin, requireFreshAdmin, requireSignature(SECTION)]

// ID de la URL: si no tiene formato de ObjectId, 404 (sin error de Mongo)
const validTenantId = (req, res, next) =>
    OBJECT_ID.test(String(req.params.tenantId || "")) ? next() : res.status(404).json({ code: "NOT_FOUND" })

// ─── Esquemas ─────────────────────────────────────────────────────────────────
// Texto de una línea: sin caracteres de control y con largo máximo
const line = (min, max) =>
    z.string().trim().min(min).max(max).refine((v) => !/[\u0000-\u001F\u007F]/.test(v), "Caracteres inválidos")

const emailField = z.string().trim().toLowerCase().max(254).regex(/^[^\s@]+@[^\s@]+\.[^\s@]+$/, "Email inválido")

const tenantFields = {
    name:         line(2, 120),
    legalName:    line(2, 160).nullable().optional(),
    country:      z.enum(COUNTRIES),
    contactEmail: emailField,
    plan:         z.enum(PLANS),
    modules:      z.array(z.enum(MODULES)).max(MODULES.length).optional(),
}

const branchSchema = z.strictObject({
    name:    line(2, 120),
    address: z.strictObject({
        street:     line(2, 160),
        city:       line(2, 80),
        postalCode: line(2, 12).optional(),
    }),
    timezone:        z.string().max(64).refine(isValidTimeZone, "Zona horaria inválida"),
    currency:        z.enum(CURRENCIES),
    languages:       z.array(z.enum(LANGUAGES)).min(1).max(LANGUAGES.length).optional(),
    defaultLanguage: z.enum(LANGUAGES).optional(),
})

const createSchema = z.strictObject({
    tenant: z.strictObject(tenantFields),
    branch: branchSchema,
    owner:  z.strictObject({ name: line(2, 80), email: emailField }),
})

const patchSchema = z
    .strictObject({
        name:      tenantFields.name.optional(),
        legalName: tenantFields.legalName,
        plan:      tenantFields.plan.optional(),
        modules:   tenantFields.modules,
        status:    z.enum(["active", "suspended"]).optional(),
    })
    .refine((v) => Object.keys(v).length > 0, "Sin cambios")

const listSchema = z.object({
    q:      z.string().trim().max(60).optional(),
    status: z.enum(["active", "suspended"]).optional(),
    page:   z.coerce.number().int().min(1).max(MAX_PAGE).optional(),
})

// Detalle de validación para el panel: solo ruta del campo y mensaje (nunca el valor)
const badRequest = (res, error) =>
    res.status(400).json({
        code: "VALIDATION_ERROR",
        fields: error.issues.slice(0, 10).map((i) => ({ path: i.path.join("."), message: i.message })),
    })

// Búsqueda por texto: se escapan los caracteres especiales de la regex
const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")

const uniqueList = (list) => (list ? [...new Set(list)] : undefined)

// Arma la sucursal a mano (país = el del restaurante, nunca del body)
const branchDoc = (tenantId, country, b) => {
    const languages = uniqueList(b.languages) || ["es"]
    return {
        tenantId,
        name: b.name,
        address: { street: b.address.street, city: b.address.city, postalCode: b.address.postalCode || null, country },
        timezone: b.timezone,
        currency: b.currency,
        languages,
        defaultLanguage: b.defaultLanguage && languages.includes(b.defaultLanguage) ? b.defaultLanguage : languages[0],
    }
}

// Mail para que el dueño elija su contraseña: link de Firebase enviado por SMTP
// (mismo circuito y cooldown de 1 por minuto que el reset). Nunca se devuelve el link.
const sendOwnerAccessMail = (email, country) => {
    sendPasswordResetEmail(email, pickLanguage(MAIL_LANG_BY_COUNTRY[country]))
        .catch((err) => console.error(esProduccion ? "Owner access mail failed 🔴" : `Owner access mail failed 🔴 ${err}`))
}

// ─── GET /superadmin/tenants ── listado paginado ──────────────────────────────
superAdminRouter.get("/superadmin/tenants", ...readGuards, async (req, res) => {
    const parsed = listSchema.safeParse(req.query)
    if (!parsed.success) return badRequest(res, parsed.error)
    const { q, status, page = 1 } = parsed.data

    const filter = {}
    if (status) filter.status = status
    if (q) {
        const rx = new RegExp(escapeRegex(q), "i")
        filter.$or = [{ name: rx }, { contactEmail: rx }]
    }

    try {
        const [total, tenants] = await Promise.all([
            Tenant.countDocuments(filter),
            Tenant.find(filter)
                .select("name country contactEmail plan modules status createdAt")
                .sort({ createdAt: -1 })
                .skip((page - 1) * PAGE_SIZE)
                .limit(PAGE_SIZE)
                .lean(),
        ])

        // Cantidad de locales de esta página, en una sola consulta
        const counts = await Branch.aggregate([
            { $match: { tenantId: { $in: tenants.map((t) => t._id) } } },
            { $group: { _id: "$tenantId", n: { $sum: 1 } } },
        ])
        const byTenant = new Map(counts.map((c) => [String(c._id), c.n]))

        return res.status(200).json({
            page,
            pages: Math.max(1, Math.ceil(total / PAGE_SIZE)),
            total,
            items: tenants.map((t) => ({
                id: String(t._id),
                name: t.name,
                country: t.country,
                contactEmail: t.contactEmail,
                plan: t.plan,
                modules: t.modules,
                status: t.status,
                createdAt: t.createdAt,
                branches: byTenant.get(String(t._id)) || 0,
            })),
        })
    } catch (error) {
        console.error("Superadmin list tenants 🔴", error)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// ─── GET /superadmin/tenants/:tenantId ── detalle ─────────────────────────────
superAdminRouter.get("/superadmin/tenants/:tenantId", ...readGuards, validTenantId, async (req, res) => {
    try {
        const tenant = await Tenant.findById(req.params.tenantId).select("-__v").lean()
        if (!tenant) return res.status(404).json({ code: "NOT_FOUND" })

        const [branches, employees] = await Promise.all([
            Branch.find({ tenantId: tenant._id })
                .select("name address timezone currency languages status createdAt")
                .sort({ createdAt: 1 })
                .limit(100)
                .lean(),
            // Sin signPinHash (select:false) ni firebaseUid: el panel no los necesita
            Employee.find({ tenantId: tenant._id })
                .select("name role branchIds active createdAt")
                .sort({ role: 1, name: 1 })
                .limit(200)
                .lean(),
        ])

        return res.status(200).json({
            tenant: {
                id: String(tenant._id),
                name: tenant.name,
                legalName: tenant.legalName,
                country: tenant.country,
                contactEmail: tenant.contactEmail,
                plan: tenant.plan,
                modules: tenant.modules,
                status: tenant.status,
                supportAccess: tenant.supportAccess,
                createdAt: tenant.createdAt,
            },
            branches: branches.map((b) => ({
                id: String(b._id),
                name: b.name,
                address: b.address,
                timezone: b.timezone,
                currency: b.currency,
                languages: b.languages,
                status: b.status,
            })),
            employees: employees.map((e) => ({
                id: String(e._id),
                name: e.name,
                role: e.role,
                branchIds: (e.branchIds || []).map(String),
                active: e.active,
            })),
        })
    } catch (error) {
        console.error("Superadmin tenant detail 🔴", error)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// ─── POST /superadmin/tenants ── alta: restaurante + primer local + dueño ─────
// Si un paso falla se deshace lo anterior (en orden inverso), para no dejar un
// restaurante sin dueño ni una cuenta de Firebase suelta.
superAdminRouter.post("/superadmin/tenants", ...writeGuards, async (req, res) => {
    const parsed = createSchema.safeParse(req.body)
    if (!parsed.success) {
        await audit(req, SECTION, "rejected", "alta: datos inválidos")
        return badRequest(res, parsed.error)
    }
    const { tenant: t, branch: b, owner } = parsed.data
    const createdBy = req.freshAdmin.uid

    // La cuenta del dueño tiene que ser nueva: nunca se le dan permisos de dueño
    // a una cuenta que ya existe (podría ser de un cliente o de otra persona).
    // Esta ruta es solo del superadmin, así que decir "ya existe" no es un oráculo.
    try {
        await auth.getUserByEmail(owner.email)
        return res.status(409).json({ code: "OWNER_EMAIL_IN_USE" })
    } catch (error) {
        if (error?.code !== "auth/user-not-found") {
            console.error("Superadmin owner lookup 🔴", error?.code || error)
            return res.status(500).json({ code: "INTERNAL_ERROR" })
        }
    }

    let tenant = null
    let branch = null
    let ownerUid = null
    try {
        tenant = await Tenant.create({
            name: t.name,
            legalName: t.legalName ?? null,
            country: t.country,
            contactEmail: t.contactEmail,
            plan: t.plan,
            modules: uniqueList(t.modules) || ["sala", "cocina"],
            createdBy,
        })

        branch = await Branch.create(branchDoc(tenant._id, t.country, b))

        // Contraseña aleatoria que nadie conoce: el dueño elige la suya con el
        // link de Firebase que le llega por mail. emailVerified: true porque solo
        // quien controla esa casilla puede usar el link (sin él no hay forma de entrar).
        const created = await auth.createUser({
            email: owner.email,
            emailVerified: true,
            password: crypto.randomBytes(32).toString("base64url"),
            displayName: owner.name,
            disabled: false,
        })
        ownerUid = created.uid

        // Merge de claims (la cuenta es nueva, pero la regla es siempre la misma)
        await auth.setCustomUserClaims(ownerUid, {
            ...(created.customClaims || {}),
            role: "admin",
            tenantId: String(tenant._id),
            branchIds: [String(branch._id)],
        })

        await Employee.create({
            tenantId: tenant._id,
            branchIds: [branch._id],
            name: owner.name,
            role: "admin",
            firebaseUid: ownerUid,
            createdBy,
        })
    } catch (error) {
        console.error("Superadmin create tenant 🔴", error?.code || error)

        // Deshacer en orden inverso. Cada paso con su propio catch: que falle uno
        // no impide intentar el resto.
        if (ownerUid) await auth.deleteUser(ownerUid).catch((e) => console.error("Rollback deleteUser 🔴", e?.code))
        if (branch) await Branch.deleteOne({ _id: branch._id }).catch((e) => console.error("Rollback branch 🔴", e))
        if (tenant) await Tenant.deleteOne({ _id: tenant._id }).catch((e) => console.error("Rollback tenant 🔴", e))

        await audit(req, SECTION, "error", `alta fallida: ${t.name}`)

        if (error?.code === "auth/email-already-exists") return res.status(409).json({ code: "OWNER_EMAIL_IN_USE" })
        if (error?.name === "ValidationError") return res.status(400).json({ code: "VALIDATION_ERROR" })
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }

    sendOwnerAccessMail(owner.email, t.country)
    await audit(req, SECTION, "ok", `alta restaurante ${tenant._id} (${t.name}) · local ${branch._id} · dueño ${owner.email}`)

    return res.status(201).json({ tenantId: String(tenant._id), branchId: String(branch._id) })
})

// ─── PATCH /superadmin/tenants/:tenantId ── plan, módulos, estado, nombre ─────
superAdminRouter.patch("/superadmin/tenants/:tenantId", ...writeGuards, validTenantId, async (req, res) => {
    const parsed = patchSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)

    const set = {}
    for (const key of ["name", "legalName", "plan", "status"]) {
        if (parsed.data[key] !== undefined) set[key] = parsed.data[key]
    }
    if (parsed.data.modules) set.modules = uniqueList(parsed.data.modules)

    try {
        const before = await Tenant.findOneAndUpdate(
            { _id: req.params.tenantId },
            { $set: set },
            { runValidators: true, returnDocument: "before" }
        ).lean()
        if (!before) return res.status(404).json({ code: "NOT_FOUND" })

        verifyToken.forgetTenant(req.params.tenantId)

        // Suspendido: se cortan YA las sesiones de todas sus cuentas (checkRevoked)
        let revoked = 0
        if (set.status === "suspended" && before.status !== "suspended") {
            const accounts = await Employee.find({ tenantId: before._id, firebaseUid: { $ne: null } })
                .select("firebaseUid")
                .lean()
            const results = await Promise.allSettled(accounts.map((a) => auth.revokeRefreshTokens(a.firebaseUid)))
            revoked = results.filter((r) => r.status === "fulfilled").length
            const failed = results.length - revoked
            if (failed) console.error(`Suspend tenant ${before._id}: ${failed} revocaciones fallaron 🔴`)
        }

        await audit(req, SECTION, "ok", `edición restaurante ${before._id}: ${Object.keys(set).join(", ")}${set.status ? ` → ${set.status}` : ""}`)
        return res.status(200).json({ ok: true, revokedSessions: revoked })
    } catch (error) {
        console.error("Superadmin patch tenant 🔴", error)
        if (error?.name === "ValidationError") return res.status(400).json({ code: "VALIDATION_ERROR" })
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// ─── POST /superadmin/tenants/:tenantId/branches ── nuevo local ───────────────
// El dueño (rol admin) ya entra a todos los locales de su restaurante
// (requireBranch), así que no hace falta tocar sus claims.
superAdminRouter.post("/superadmin/tenants/:tenantId/branches", ...writeGuards, validTenantId, async (req, res) => {
    const parsed = branchSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)

    try {
        const tenant = await Tenant.findById(req.params.tenantId).select("country modules").lean()
        if (!tenant) return res.status(404).json({ code: "NOT_FOUND" })

        // Más de un local solo con el módulo multi-local contratado
        const existing = await Branch.countDocuments({ tenantId: tenant._id })
        if (existing >= 1 && !tenant.modules?.includes("multi_local")) {
            return res.status(409).json({ code: "MODULE_REQUIRED", module: "multi_local" })
        }

        const branch = await Branch.create(branchDoc(tenant._id, tenant.country, parsed.data))
        await audit(req, SECTION, "ok", `nuevo local ${branch._id} en restaurante ${tenant._id}`)
        return res.status(201).json({ branchId: String(branch._id) })
    } catch (error) {
        if (error?.code === 11000) return res.status(409).json({ code: "BRANCH_NAME_IN_USE" })
        console.error("Superadmin create branch 🔴", error)
        if (error?.name === "ValidationError") return res.status(400).json({ code: "VALIDATION_ERROR" })
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// ─── POST /superadmin/tenants/:tenantId/owner/access-mail ── reenviar acceso ──
// Para cuando el dueño perdió el mail. Sin clave de firma (no cambia nada),
// pero con claims frescas y el cooldown de 1 mail por minuto por casilla.
superAdminRouter.post("/superadmin/tenants/:tenantId/owner/access-mail", adminMiddleware, onlySuperadmin, requireFreshAdmin, validTenantId, async (req, res) => {
    try {
        const tenant = await Tenant.findById(req.params.tenantId).select("country").lean()
        if (!tenant) return res.status(404).json({ code: "NOT_FOUND" })

        const owner = await Employee.findOne({ tenantId: tenant._id, role: "admin", active: true, firebaseUid: { $ne: null } })
            .sort({ createdAt: 1 })
            .select("firebaseUid")
            .lean()
        if (!owner) return res.status(404).json({ code: "OWNER_NOT_FOUND" })

        const user = await auth.getUser(owner.firebaseUid)
        if (!user.email) return res.status(404).json({ code: "OWNER_NOT_FOUND" })

        sendOwnerAccessMail(user.email, tenant.country)
        await audit(req, SECTION, "ok", `reenvío de acceso al dueño de ${tenant._id}`)
        return res.status(202).json({ ok: true })
    } catch (error) {
        console.error("Superadmin owner access mail 🔴", error?.code || error)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

module.exports = superAdminRouter