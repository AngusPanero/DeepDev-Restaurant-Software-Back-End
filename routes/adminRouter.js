// ─────────────────────────────────────────────────────────────────────────────
// Panel del DUEÑO del restaurante (rol "admin"). Front: /admin (AdminDashboard).
//
// Todas las rutas:  verifyToken → requireRole("admin") → loadOwner
//   - verifyToken: token verificado con checkRevoked; uid, rol y restaurante
//     salen SIEMPRE del token, nunca del body, query o params.
//   - requireRole("admin"): además corta si el restaurante está desactivado.
//   - loadOwner: el token tiene que corresponder al dueño activo en la base
//     (si el superadmin lo dio de baja, no entra aunque el token siga vivo).
// Lo sensible (locales, impresoras, personal) lleva la clave de firma del dueño
// (ownerSign): su signPin con bloqueo atómico (5 fallos → 423 por 15 min).
// Todo se busca con { _id, tenantId }: lo de otro restaurante da 404.
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const crypto = require("crypto")
const { z } = require("zod")
const adminRouter = express.Router()

const auth = require("../config/firebase")
const Tenant = require("../models/TenantSchema")
const Branch = require("../models/BranchSchema")
const Employee = require("../models/EmployeeSchema")
const Printer = require("../models/PrinterSchema")
const Device = require("../models/DeviceSchema")
const FloorPlan = require("../models/FloorPlanSchema")
const { MenuCategory } = require("../models/MenuItemSchema")
const { pairingHash, forgetKey } = require("./deviceRouter")
const { ROLES_WITH_ACCOUNT } = Employee
const { LANGUAGES, isValidTimeZone } = Branch
const { STATIONS, MAX_PER_BRANCH } = Printer
const { serverCurrency } = Tenant
const DEVICES_PER_BRANCH = Device.MAX_PER_BRANCH
const { TABLE_SHAPES, LIMITS: PLAN, tableSize } = FloorPlan

const { audit } = require("../middleware/requireSignature")
const { ownerGuards, ownerSign, checkOwnerPin, validId } = require("../middleware/ownerGuard")
const { line, objectId, badRequest } = require("../utils/validators")
const { hashPin, isWeakPin, EMPLOYEE_PIN_REGEX } = require("../utils/signPin")
const { sendPasswordResetEmail, pickLanguage } = require("./contactRouter")

const FRESH_LOGIN_MS = 10 * 60 * 1000 // primera clave: solo con un login de hace menos de 10 min
const MAIL_LANG_BY_COUNTRY = { ES: "es-ES", CH: "de-CH", AR: "es-AR" }
// Qué módulo hace falta para cada rol de personal
const MODULE_FOR_ROLE = { camarero: "sala", caja: "sala", cocina: "cocina", barra: "cocina", repartidor: "delivery", encargado: null }
const STAFF_ROLES = ["encargado", "caja", "camarero", "cocina", "barra", "repartidor"]

// ─── Esquemas ─────────────────────────────────────────────────────────────────
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/
const FLOOR_KEY = /^[a-z0-9-]{1,24}$/
// Keys de las plantas del plano de un local (para validar lo que manda el panel)
const floorKeysOf = async (tenantId, branchId) => {
    const plan = await FloorPlan.findOne({ tenantId, branchId }).select("floors.key").lean()
    return new Set((plan?.floors || []).map((f) => f.key))
}
const YMD = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/
const pinField = z.string().regex(EMPLOYEE_PIN_REGEX, "La clave tiene 4 a 6 dígitos")
const emailField = z.string().trim().toLowerCase().max(254).regex(/^[^\s@]+@[^\s@]+\.[^\s@]+$/, "Email inválido")

const addressSchema = z.strictObject({ street: line(2, 160), city: line(2, 80), postalCode: line(2, 16).optional() })
const branchCreateSchema = z.strictObject({
    name: line(2, 120),
    address: addressSchema,
    timezone: z.string().max(64).refine(isValidTimeZone, "Zona horaria inválida"),
    languages: z.array(z.enum(LANGUAGES)).min(1).max(LANGUAGES.length).optional(),
})
const slotSchema = z.strictObject({
    channel: z.enum(["pickup", "delivery"]),
    day: z.number().int().min(0).max(6),
    open: z.string().regex(HHMM),
    close: z.string().regex(HHMM),
}).refine((s) => s.open !== s.close, "Apertura y cierre iguales")
// Dos franjas del mismo día y canal no se pueden pisar (si cierra antes de
// abrir, cruza la medianoche). La misma regla que el panel, pero acá es la que vale.
const toMin = (hhmm) => Number(hhmm.slice(0, 2)) * 60 + Number(hhmm.slice(3, 5))
const slotSpan = (s) => { const o = toMin(s.open); let c = toMin(s.close); if (c <= o) c += 1440; return [o, c] }
// También entre días seguidos: el viernes 20:00–01:00 pisa al sábado 00:30–02:00
const pairOverlaps = (a, b) => {
    if (a.channel !== b.channel) return false
    const [ao, ac] = slotSpan(a), [bo, bc] = slotSpan(b)
    const hit = (x0, x1, y0, y1) => x0 < y1 && y0 < x1
    if (a.day === b.day && hit(ao, ac, bo, bc)) return true
    if ((a.day + 1) % 7 === b.day && hit(ao, ac, bo + 1440, bc + 1440)) return true
    if ((b.day + 1) % 7 === a.day && hit(bo, bc, ao + 1440, ac + 1440)) return true
    return false
}
const slotsOverlap = (slots) => {
    for (let i = 0; i < slots.length; i++) for (let j = i + 1; j < slots.length; j++) {
        if (pairOverlaps(slots[i], slots[j])) return true
    }
    return false
}

const specialDaySchema = z.strictObject({
    date: z.string().regex(YMD),
    closed: z.boolean(),
    open: z.string().regex(HHMM).nullable().optional(),
    close: z.string().regex(HHMM).nullable().optional(),
    note: line(1, 120).nullable().optional(),
}).refine((d) => d.closed || (!!d.open && !!d.close && d.open !== d.close), "Horario del día especial incompleto")
const branchPatchSchema = z.strictObject({
    name: line(2, 120).optional(),
    address: addressSchema.optional(),
    timezone: z.string().max(64).refine(isValidTimeZone, "Zona horaria inválida").optional(),
    languages: z.array(z.enum(LANGUAGES)).min(1).max(LANGUAGES.length).optional(),
    physicallyClosed: z.boolean().optional(),
    ordering: z.strictObject({
        enabled: z.boolean().optional(),
        slots: z.array(slotSchema).max(42).refine((v) => !slotsOverlap(v), "Hay horarios superpuestos").optional(),
        specialDays: z.array(specialDaySchema).max(120).optional(),
        lastOrderMinutes: z.number().int().min(0).max(180).optional(),
        maxOrdersPer15Min: z.number().int().min(1).max(500).nullable().optional(),
    }).optional(),
    // Aviso de pedido repetido: plazo en minutos (0 = apagado) y categorías que no avisan
    duplicateCheck: z.strictObject({
        windowMin: z.number().int().min(0).max(30),
        skipCategoryIds: z.array(objectId).max(50),
    }).optional(),
    // Destinos de impresión: impresora por defecto y reglas fijas planta + estación → impresora
    printRouting: z.strictObject({
        defaultPrinterId: objectId.nullable(),
        routes: z.array(z.strictObject({
            floorKey: z.string().regex(FLOOR_KEY),
            station: z.enum(["cocina", "barra"]),
            printerId: objectId,
        })).max(20).refine((v) => new Set(v.map((x) => `${x.floorKey}:${x.station}`)).size === v.length, "Regla repetida"),
    }).optional(),
}).refine((v) => Object.keys(v).length > 0, "Sin cambios")

const printerCreateSchema = z.strictObject({ name: line(2, 60), station: z.enum(STATIONS).optional() })
const printerPatchSchema = z.strictObject({
    name: line(2, 60).optional(),
    station: z.enum(STATIONS).optional(),
    floorKeys: z.array(z.string().regex(FLOOR_KEY)).max(5).optional(), // vacío = todas las plantas
    primary: z.boolean().optional(),
})
    .refine((v) => Object.keys(v).length > 0, "Sin cambios")

const employeeCreateSchema = z.strictObject({
    name: line(2, 80),
    role: z.enum(STAFF_ROLES), // el dueño nunca crea otro admin
    branchIds: z.array(objectId).min(1).max(20),
    email: emailField.optional(),
    signPin: pinField,
    contractMinutesWeek: z.number().int().min(0).max(80 * 60).nullable().optional(),
}).refine((v) => !ROLES_WITH_ACCOUNT.includes(v.role) || !!v.email, { message: "Este rol necesita mail", path: ["email"] })
const employeePatchSchema = z.strictObject({
    name: line(2, 80).optional(),
    branchIds: z.array(objectId).min(1).max(20).optional(),
    contractMinutesWeek: z.number().int().min(0).max(80 * 60).nullable().optional(),
})
    .refine((v) => Object.keys(v).length > 0, "Sin cambios")

const unique = (list) => [...new Set(list)]
const hasModule = (req, m) => !m || req.restaurant.modules?.includes(m)

// Base pública de la API para la URL de Server Direct Print (https obligatorio)
const publicApiBase = () => {
    const base = String(process.env.PUBLIC_API_URL || process.env.BACKEND_RENDER_URL || "").trim().replace(/\/$/, "")
    return /^https:\/\//.test(base) ? base : null
}
// Clave nueva de impresora: 256 bits al azar; se guarda solo el SHA-256
const newPrinterKey = () => {
    const key = crypto.randomBytes(32).toString("base64url")
    return { key, keyHash: crypto.createHash("sha256").update(key).digest("hex"), keyPrefix: key.slice(0, 6) }
}
const sdpUrl = (printerId, key) => `${publicApiBase()}/sdp/${printerId}/${key}`

// Locales del restaurante que existen y están activos (nunca de otro restaurante)
async function ownBranchIds(req, ids) {
    const wanted = unique(ids)
    const found = await Branch.find({ _id: { $in: wanted }, tenantId: req.tenant.tenantId, status: "active" }).select("_id").lean()
    return found.length === wanted.length ? wanted : null
}

const ownerMailLang = (req) => pickLanguage(MAIL_LANG_BY_COUNTRY[req.restaurant.country])

// ═════════════════════════════════════════════════════════════════════════════
//  Resumen
// ═════════════════════════════════════════════════════════════════════════════
adminRouter.get("/admin/overview", ...ownerGuards, async (req, res) => {
    try {
        const tenantId = req.tenant.tenantId
        const [branches, printers, employees, devices, plans] = await Promise.all([
            Branch.find({ tenantId }).select("name address timezone languages physicallyClosed ordering status duplicateCheck printRouting").sort({ createdAt: 1 }).limit(40).lean(),
            Printer.find({ tenantId }).select("branchId name station floorKeys primary model keyPrefix status lastSeenAt lastJobAt failedJobs").sort({ createdAt: 1 }).limit(200).lean(),
            Employee.find({ tenantId }).select("name role branchIds active pinLockedUntil pinUpdatedAt contractMinutesWeek").sort({ role: 1, name: 1 }).limit(500).lean(),
            Device.find({ tenantId, status: { $ne: "revoked" } }).select("branchId name kind personal status pairingExpiresAt pairedAt lastSeenAt").sort({ createdAt: 1 }).limit(600).lean(),
            FloorPlan.find({ tenantId }).select("branchId floors.key floors.name").limit(40).lean(),
        ])
        const floorsOf = (branchId) => (plans.find((p) => String(p.branchId) === String(branchId))?.floors || []).map((f) => ({ key: f.key, name: f.name }))
        const r = req.restaurant
        res.set("Cache-Control", "no-store")
        return res.status(200).json({
            currency: serverCurrency(),
            limits: { printersPerBranch: MAX_PER_BRANCH, devicesPerBranch: DEVICES_PER_BRANCH },
            restaurant: { name: r.name, country: r.country, product: r.product, modules: r.modules, maxBranches: r.maxBranches, branchCount: r.branchCount },
            owner: {
                name: req.owner.name,
                hasPin: req.owner.hasPin,
                pinLocked: !!(req.owner.pinLockedUntil && new Date(req.owner.pinLockedUntil) > new Date()),
            },
            branches: branches.map((b) => ({
                id: String(b._id), name: b.name, address: b.address, timezone: b.timezone, languages: b.languages,
                physicallyClosed: b.physicallyClosed, status: b.status,
                ordering: {
                    enabled: b.ordering?.enabled === true, slots: b.ordering?.slots || [], specialDays: b.ordering?.specialDays || [],
                    lastOrderMinutes: b.ordering?.lastOrderMinutes ?? 30, maxOrdersPer15Min: b.ordering?.maxOrdersPer15Min ?? null,
                    pausedUntil: b.ordering?.pausedUntil || null, pauseReason: b.ordering?.pauseReason || null,
                },
                floors: floorsOf(b._id),
                duplicateCheck: {
                    windowMin: b.duplicateCheck?.windowMin ?? 5,
                    skipCategoryIds: (b.duplicateCheck?.skipCategoryIds || []).map(String),
                },
                printRouting: {
                    defaultPrinterId: b.printRouting?.defaultPrinterId ? String(b.printRouting.defaultPrinterId) : null,
                    routes: (b.printRouting?.routes || []).map((x) => ({ floorKey: x.floorKey, station: x.station, printerId: String(x.printerId) })),
                },
            })),
            printers: printers.map((p) => ({
                id: String(p._id), branchId: String(p.branchId), name: p.name, station: p.station, model: p.model,
                floorKeys: p.floorKeys || [], primary: !!p.primary,
                keyPrefix: p.keyPrefix, status: p.status, lastSeenAt: p.lastSeenAt, lastJobAt: p.lastJobAt, failedJobs: p.failedJobs,
            })),
            employees: employees.filter((e) => e.role !== "admin").map((e) => ({
                id: String(e._id), name: e.name, role: e.role, branchIds: (e.branchIds || []).map(String), active: e.active,
                pinLocked: !!(e.pinLockedUntil && new Date(e.pinLockedUntil) > new Date()),
                contractMinutesWeek: e.contractMinutesWeek ?? null,
            })),
            devices: devices.map((d) => ({
                id: String(d._id), branchId: String(d.branchId), name: d.name, status: d.status, kind: d.kind || "sala", personal: !!d.personal,
                // Un pendiente vencido se muestra como tal: hace falta un código nuevo
                pairingExpiresAt: d.status === "pending" ? d.pairingExpiresAt : null,
                pairedAt: d.pairedAt, lastSeenAt: d.lastSeenAt,
            })),
        })
    } catch (error) {
        console.error("Admin overview 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Clave de firma del dueño
// ═════════════════════════════════════════════════════════════════════════════
// Primera vez: solo con un login reciente (si alguien encuentra la sesión abierta
// horas después, no puede poner su propia clave). Después: con la clave actual.
adminRouter.post("/admin/sign-pin", ...ownerGuards, async (req, res) => {
    const parsed = z.strictObject({ newPin: pinField, currentPin: z.string().max(6).optional() }).safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const { newPin, currentPin } = parsed.data
    if (isWeakPin(newPin)) return res.status(400).json({ code: "WEAK_PIN" })

    try {
        if (req.owner.hasPin) {
            const error = await checkOwnerPin(req, res, currentPin, "clave-dueno")
            if (error) return
        } else {
            const authTime = Number(req.user.auth_time || 0) * 1000
            if (!authTime || Date.now() - authTime > FRESH_LOGIN_MS) return res.status(401).json({ code: "REAUTH_REQUIRED" })
        }
        const signPinHash = await hashPin(newPin, EMPLOYEE_PIN_REGEX)
        await Employee.updateOne({ _id: req.owner.empId }, { $set: { signPinHash, pinUpdatedAt: new Date(), pinFailedCount: 0, pinLockedUntil: null } })
        await audit(req, "clave-dueno", "ok", req.owner.hasPin ? "cambio de clave de firma" : "clave de firma creada")
        return res.status(200).json({ ok: true })
    } catch (error) {
        console.error("Admin sign-pin 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Locales
// ═════════════════════════════════════════════════════════════════════════════
// Alta: reserva el lugar en la misma operación (branchCount < maxBranches)
adminRouter.post("/admin/branches", ...ownerGuards, ownerSign("locales"), async (req, res) => {
    const parsed = branchCreateSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const b = parsed.data
    const tenantId = req.tenant.tenantId

    const slot = await Tenant.reserveBranchSlot(tenantId)
    if (!slot) return res.status(409).json({ code: "BRANCH_LIMIT", maxBranches: req.restaurant.maxBranches })

    try {
        const languages = unique(b.languages || ["es"])
        const branch = await Branch.create({
            tenantId, name: b.name,
            address: { street: b.address.street, city: b.address.city, postalCode: b.address.postalCode || null, country: req.restaurant.country },
            timezone: b.timezone, languages, defaultLanguage: languages[0],
        })
        await audit(req, "locales", "ok", `nuevo local ${branch._id}`)
        return res.status(201).json({ branchId: String(branch._id) })
    } catch (error) {
        await Tenant.releaseBranchSlot(tenantId).catch(() => {})
        if (error?.code === 11000) return res.status(409).json({ code: "BRANCH_NAME_IN_USE" })
        if (error?.name === "ValidationError") return res.status(400).json({ code: "VALIDATION_ERROR" })
        console.error("Admin create branch 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// Datos, idiomas y pedidos online. Sin clave: no da acceso a nada nuevo.
adminRouter.patch("/admin/branches/:branchId", ...ownerGuards, validId("branchId"), async (req, res) => {
    const parsed = branchPatchSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const d = parsed.data
    if (d.ordering?.enabled === true && !hasModule(req, "pedidos_online")) return res.status(409).json({ code: "MODULE_REQUIRED", module: "pedidos_online" })

    // Arma el $set a mano: nunca se pasa el body a Mongo
    const set = {}
    if (d.name) set.name = d.name
    if (d.address) Object.assign(set, { "address.street": d.address.street, "address.city": d.address.city, "address.postalCode": d.address.postalCode || null })
    if (d.timezone) set.timezone = d.timezone
    if (d.languages) { const l = unique(d.languages); set.languages = l; set.defaultLanguage = l[0] }
    if (d.physicallyClosed !== undefined) set.physicallyClosed = d.physicallyClosed
    if (d.ordering) for (const [k, v] of Object.entries(d.ordering)) if (v !== undefined) set[`ordering.${k}`] = v

    try {
        // Lo que llega con ids se valida contra la base: categorías del restaurante,
        // impresoras activas (y no de caja) de ESTE local y plantas de su plano
        if (d.duplicateCheck) {
            const ids = unique(d.duplicateCheck.skipCategoryIds)
            const n = ids.length ? await MenuCategory.countDocuments({ _id: { $in: ids }, tenantId: req.tenant.tenantId }) : 0
            if (n !== ids.length) return res.status(400).json({ code: "VALIDATION_ERROR" })
            set["duplicateCheck.windowMin"] = d.duplicateCheck.windowMin
            set["duplicateCheck.skipCategoryIds"] = ids
        }
        if (d.printRouting) {
            const pr = d.printRouting
            const ids = unique([...(pr.defaultPrinterId ? [pr.defaultPrinterId] : []), ...pr.routes.map((x) => x.printerId)])
            const [okPrinters, floors] = await Promise.all([
                ids.length ? Printer.countDocuments({ _id: { $in: ids }, tenantId: req.tenant.tenantId, branchId: req.params.branchId, status: "active", station: { $ne: "caja" } }) : 0,
                floorKeysOf(req.tenant.tenantId, req.params.branchId),
            ])
            if (okPrinters !== ids.length || pr.routes.some((x) => !floors.has(x.floorKey))) return res.status(400).json({ code: "VALIDATION_ERROR" })
            set["printRouting.defaultPrinterId"] = pr.defaultPrinterId
            set["printRouting.routes"] = pr.routes.map((x) => ({ floorKey: x.floorKey, station: x.station, printerId: x.printerId }))
        }
        const branch = await Branch.findOneAndUpdate(
            { _id: req.params.branchId, tenantId: req.tenant.tenantId },
            { $set: set },
            { runValidators: true, returnDocument: "after" }
        ).select("_id").lean()
        if (!branch) return res.status(404).json({ code: "NOT_FOUND" })
        await audit(req, "locales", "ok", `edición local ${branch._id}: ${Object.keys(set).map((k) => k.split(".")[0]).filter((k, i, a) => a.indexOf(k) === i).join(", ")}`)
        return res.status(200).json({ ok: true })
    } catch (error) {
        if (error?.code === 11000) return res.status(409).json({ code: "BRANCH_NAME_IN_USE" })
        if (error?.name === "ValidationError" || error?.name === "CastError") return res.status(400).json({ code: "VALIDATION_ERROR" })
        console.error("Admin patch branch 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// Pausar o reanudar los pedidos online de un local (acción rápida, sin clave)
adminRouter.post("/admin/branches/:branchId/pause", ...ownerGuards, validId("branchId"), async (req, res) => {
    const parsed = z.strictObject({ minutes: z.number().int().min(0).max(240), reason: line(2, 160).optional() }).safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    if (!hasModule(req, "pedidos_online")) return res.status(409).json({ code: "MODULE_REQUIRED", module: "pedidos_online" })
    const { minutes, reason } = parsed.data
    const pausedUntil = minutes ? new Date(Date.now() + minutes * 60000) : null
    try {
        const r = await Branch.updateOne(
            { _id: req.params.branchId, tenantId: req.tenant.tenantId, status: "active" },
            { $set: { "ordering.pausedUntil": pausedUntil, "ordering.pauseReason": minutes ? reason || null : null } }
        )
        if (!r.matchedCount) return res.status(404).json({ code: "NOT_FOUND" })
        await audit(req, "locales", "ok", minutes ? `pausa de pedidos ${minutes} min en ${req.params.branchId}` : `pedidos reanudados en ${req.params.branchId}`)
        return res.status(200).json({ ok: true, pausedUntil })
    } catch (error) {
        console.error("Admin pause 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// Activar o dar de baja un local. La baja libera su lugar; siempre queda al menos uno.
adminRouter.post("/admin/branches/:branchId/status", ...ownerGuards, validId("branchId"), ownerSign("locales"), async (req, res) => {
    const parsed = z.strictObject({ status: z.enum(["active", "inactive"]) }).safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const tenantId = req.tenant.tenantId
    const branchId = req.params.branchId

    try {
        if (parsed.data.status === "inactive") {
            // Primero se "reserva" la baja: solo si queda más de uno (atómico)
            const ok = await Tenant.findOneAndUpdate({ _id: tenantId, branchCount: { $gt: 1 } }, { $inc: { branchCount: -1 } }).lean()
            if (!ok) return res.status(409).json({ code: "LAST_BRANCH" })
            const b = await Branch.findOneAndUpdate({ _id: branchId, tenantId, status: "active" }, { $set: { status: "inactive" } }).lean()
            if (!b) {
                await Tenant.updateOne({ _id: tenantId }, { $inc: { branchCount: 1 } })
                return res.status(404).json({ code: "NOT_FOUND" })
            }
        } else {
            const slot = await Tenant.reserveBranchSlot(tenantId)
            if (!slot) return res.status(409).json({ code: "BRANCH_LIMIT", maxBranches: req.restaurant.maxBranches })
            const b = await Branch.findOneAndUpdate({ _id: branchId, tenantId, status: "inactive" }, { $set: { status: "active" } }).lean()
            if (!b) {
                await Tenant.releaseBranchSlot(tenantId)
                return res.status(404).json({ code: "NOT_FOUND" })
            }
        }
        await audit(req, "locales", "ok", `local ${branchId} → ${parsed.data.status}`)
        return res.status(200).json({ ok: true })
    } catch (error) {
        console.error("Admin branch status 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Impresoras
// ═════════════════════════════════════════════════════════════════════════════
// La URL con la clave se devuelve UNA sola vez (no-store): el dueño la pega en
// la configuración de Server Direct Print de la Epson.
adminRouter.post("/admin/branches/:branchId/printers", ...ownerGuards, validId("branchId"), ownerSign("impresoras"), async (req, res) => {
    const parsed = printerCreateSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    if (!publicApiBase()) return res.status(500).json({ code: "PUBLIC_API_URL_MISSING" })
    const tenantId = req.tenant.tenantId

    try {
        const branch = await Branch.findOne({ _id: req.params.branchId, tenantId, status: "active" }).select("_id").lean()
        if (!branch) return res.status(404).json({ code: "NOT_FOUND" })
        const count = await Printer.countDocuments({ tenantId, branchId: branch._id, status: "active" })
        if (count >= MAX_PER_BRANCH) return res.status(409).json({ code: "PRINTER_LIMIT", max: MAX_PER_BRANCH })

        const { key, keyHash, keyPrefix } = newPrinterKey()
        const printer = await Printer.create({
            tenantId, branchId: branch._id, name: parsed.data.name, station: parsed.data.station || "general",
            keyHash, keyPrefix, createdBy: req.user.uid,
        })
        await audit(req, "impresoras", "ok", `impresora ${printer._id} en local ${branch._id}`)
        res.set("Cache-Control", "no-store")
        return res.status(201).json({ printerId: String(printer._id), sdpUrl: sdpUrl(printer._id, key) })
    } catch (error) {
        if (error?.code === 11000) return res.status(409).json({ code: "PRINTER_NAME_IN_USE" })
        console.error("Admin create printer 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

adminRouter.patch("/admin/printers/:printerId", ...ownerGuards, validId("printerId"), async (req, res) => {
    const parsed = printerPatchSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const d = parsed.data
    const set = {}
    if (d.name) set.name = d.name
    if (d.station) set.station = d.station
    if (d.primary !== undefined) set.primary = d.primary
    try {
        const printer = await Printer.findOne({ _id: req.params.printerId, tenantId: req.tenant.tenantId, status: "active" }).select("branchId").lean()
        if (!printer) return res.status(404).json({ code: "NOT_FOUND" })
        if (d.floorKeys) {
            const keys = unique(d.floorKeys)
            const floors = await floorKeysOf(req.tenant.tenantId, printer.branchId)
            if (keys.some((k) => !floors.has(k))) return res.status(400).json({ code: "VALIDATION_ERROR" })
            set.floorKeys = keys
        }
        const r = await Printer.updateOne({ _id: printer._id, tenantId: req.tenant.tenantId, status: "active" }, { $set: set }, { runValidators: true })
        if (!r.matchedCount) return res.status(404).json({ code: "NOT_FOUND" })
        await audit(req, "impresoras", "ok", `edición impresora ${printer._id}: ${Object.keys(set).join(", ")}`)
        return res.status(200).json({ ok: true })
    } catch (error) {
        if (error?.code === 11000) return res.status(409).json({ code: "PRINTER_NAME_IN_USE" })
        console.error("Admin patch printer 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// Clave nueva: la vieja deja de servir en ese instante
adminRouter.post("/admin/printers/:printerId/rotate", ...ownerGuards, validId("printerId"), ownerSign("impresoras"), async (req, res) => {
    if (!publicApiBase()) return res.status(500).json({ code: "PUBLIC_API_URL_MISSING" })
    try {
        const { key, keyHash, keyPrefix } = newPrinterKey()
        const r = await Printer.updateOne(
            { _id: req.params.printerId, tenantId: req.tenant.tenantId, status: "active" },
            { $set: { keyHash, keyPrefix, keyRotatedAt: new Date() } }
        )
        if (!r.matchedCount) return res.status(404).json({ code: "NOT_FOUND" })
        await audit(req, "impresoras", "ok", `clave nueva impresora ${req.params.printerId}`)
        res.set("Cache-Control", "no-store")
        return res.status(200).json({ sdpUrl: sdpUrl(req.params.printerId, key) })
    } catch (error) {
        console.error("Admin rotate printer 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

adminRouter.post("/admin/printers/:printerId/revoke", ...ownerGuards, validId("printerId"), ownerSign("impresoras"), async (req, res) => {
    try {
        const r = await Printer.updateOne(
            { _id: req.params.printerId, tenantId: req.tenant.tenantId, status: "active" },
            { $set: { status: "revoked", revokedAt: new Date() } }
        )
        if (!r.matchedCount) return res.status(404).json({ code: "NOT_FOUND" })
        await audit(req, "impresoras", "ok", `impresora ${req.params.printerId} revocada`)
        return res.status(200).json({ ok: true })
    } catch (error) {
        console.error("Admin revoke printer 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Personal
// ═════════════════════════════════════════════════════════════════════════════
// Camarero, cocina y barra: sin cuenta, se identifican con su signPin en el
// equipo del local. Encargado y repartidor: cuenta de Firebase nueva (mail sin
// cuenta previa) y eligen su contraseña con el link que les llega.
adminRouter.post("/admin/employees", ...ownerGuards, ownerSign("personal"), async (req, res) => {
    const parsed = employeeCreateSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const e = parsed.data
    if (isWeakPin(e.signPin)) return res.status(400).json({ code: "WEAK_PIN" })
    if (!hasModule(req, MODULE_FOR_ROLE[e.role])) return res.status(409).json({ code: "MODULE_REQUIRED", module: MODULE_FOR_ROLE[e.role] })

    const tenantId = req.tenant.tenantId
    const branchIds = await ownBranchIds(req, e.branchIds)
    if (!branchIds) return res.status(400).json({ code: "INVALID_BRANCHES" })

    const withAccount = ROLES_WITH_ACCOUNT.includes(e.role)
    let uid = null
    try {
        if (withAccount) {
            // Solo cuentas nuevas: nunca se le da un rol a una cuenta existente
            try {
                await auth.getUserByEmail(e.email)
                return res.status(409).json({ code: "EMAIL_IN_USE" })
            } catch (err) {
                if (err?.code !== "auth/user-not-found") throw err
            }
            const created = await auth.createUser({
                email: e.email, emailVerified: true, displayName: e.name,
                password: crypto.randomBytes(32).toString("base64url"),
            })
            uid = created.uid
            await auth.setCustomUserClaims(uid, { ...(created.customClaims || {}), role: e.role, tenantId: String(tenantId), branchIds })
        }

        const signPinHash = await hashPin(e.signPin, EMPLOYEE_PIN_REGEX)
        const emp = await Employee.create({
            tenantId, branchIds, name: e.name, role: e.role, firebaseUid: uid, signPinHash, pinUpdatedAt: new Date(), createdBy: req.user.uid,
            contractMinutesWeek: e.contractMinutesWeek ?? null,
        })
        if (withAccount) sendPasswordResetEmail(e.email, ownerMailLang(req)).catch((err) => console.error("Staff access mail 🔴", err?.code))
        await audit(req, "personal", "ok", `alta ${e.role} ${emp._id}`)
        return res.status(201).json({ employeeId: String(emp._id) })
    } catch (error) {
        if (uid) await auth.deleteUser(uid).catch((err) => console.error("Rollback deleteUser 🔴", err?.code))
        await audit(req, "personal", "error", `alta ${e.role} fallida`)
        if (error?.code === "auth/email-already-exists") return res.status(409).json({ code: "EMAIL_IN_USE" })
        if (error?.name === "ValidationError") return res.status(400).json({ code: "VALIDATION_ERROR" })
        console.error("Admin create employee 🔴", error?.code || error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// Nombre y locales. Si tiene cuenta, se actualizan sus claims (merge) y se
// revocan sus sesiones para que el cambio rija ya.
adminRouter.patch("/admin/employees/:employeeId", ...ownerGuards, validId("employeeId"), ownerSign("personal"), async (req, res) => {
    const parsed = employeePatchSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const tenantId = req.tenant.tenantId
    try {
        const emp = await Employee.findOne({ _id: req.params.employeeId, tenantId, role: { $ne: "admin" } }).select("role firebaseUid").lean()
        if (!emp) return res.status(404).json({ code: "NOT_FOUND" })

        const set = {}
        if (parsed.data.name) set.name = parsed.data.name
        if (parsed.data.contractMinutesWeek !== undefined) set.contractMinutesWeek = parsed.data.contractMinutesWeek
        if (parsed.data.branchIds) {
            const ids = await ownBranchIds(req, parsed.data.branchIds)
            if (!ids) return res.status(400).json({ code: "INVALID_BRANCHES" })
            set.branchIds = ids
        }
        await Employee.updateOne({ _id: emp._id, tenantId }, { $set: set }, { runValidators: true })

        if (set.branchIds && emp.firebaseUid) {
            const user = await auth.getUser(emp.firebaseUid)
            await auth.setCustomUserClaims(emp.firebaseUid, { ...(user.customClaims || {}), branchIds: set.branchIds })
            await auth.revokeRefreshTokens(emp.firebaseUid)
        }
        await audit(req, "personal", "ok", `edición empleado ${emp._id}: ${Object.keys(set).join(", ")}`)
        return res.status(200).json({ ok: true })
    } catch (error) {
        console.error("Admin patch employee 🔴", error?.code || error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// Alta o baja. Nunca se borra (rompería la auditoría). La baja deshabilita la
// cuenta en Firebase y corta sus sesiones al instante.
adminRouter.post("/admin/employees/:employeeId/status", ...ownerGuards, validId("employeeId"), ownerSign("personal"), async (req, res) => {
    const parsed = z.strictObject({ active: z.boolean() }).safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const active = parsed.data.active
    const tenantId = req.tenant.tenantId
    try {
        const emp = await Employee.findOneAndUpdate(
            { _id: req.params.employeeId, tenantId, role: { $ne: "admin" }, active: !active },
            { $set: { active, deactivatedAt: active ? null : new Date() } }
        ).select("firebaseUid").lean()
        if (!emp) return res.status(404).json({ code: "NOT_FOUND" })
        if (emp.firebaseUid) {
            await auth.updateUser(emp.firebaseUid, { disabled: !active })
            if (!active) await auth.revokeRefreshTokens(emp.firebaseUid)
        }
        await audit(req, "personal", "ok", `empleado ${emp._id} → ${active ? "activo" : "baja"}`)
        return res.status(200).json({ ok: true })
    } catch (error) {
        console.error("Admin employee status 🔴", error?.code || error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// Clave nueva para un empleado (la olvidó o quedó bloqueado). La elige el dueño
// con el empleado al lado; se guarda solo el hash.
adminRouter.post("/admin/employees/:employeeId/sign-pin", ...ownerGuards, validId("employeeId"), ownerSign("personal"), async (req, res) => {
    const parsed = z.strictObject({ newPin: pinField }).safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    if (isWeakPin(parsed.data.newPin)) return res.status(400).json({ code: "WEAK_PIN" })
    try {
        const signPinHash = await hashPin(parsed.data.newPin, EMPLOYEE_PIN_REGEX)
        const r = await Employee.updateOne(
            { _id: req.params.employeeId, tenantId: req.tenant.tenantId, role: { $ne: "admin" }, active: true },
            { $set: { signPinHash, pinUpdatedAt: new Date(), pinFailedCount: 0, pinLockedUntil: null } }
        )
        if (!r.matchedCount) return res.status(404).json({ code: "NOT_FOUND" })
        await audit(req, "personal", "ok", `clave nueva empleado ${req.params.employeeId}`)
        return res.status(200).json({ ok: true })
    } catch (error) {
        console.error("Admin employee pin 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Equipos del local (tablets, pantallas, móviles de sala)
// ═════════════════════════════════════════════════════════════════════════════
const PAIRING_TTL_MS = 10 * 60 * 1000
const deviceNameSchema = z.strictObject({ name: line(2, 60) })
const deviceCreateSchema = z.strictObject({ name: line(2, 60), kind: z.enum(Device.DEVICE_KINDS).default("sala"), personal: z.boolean().default(false) })
const devicePersonalSchema = z.strictObject({ personal: z.boolean() })
const deviceKindSchema = z.strictObject({ kind: z.enum(Device.DEVICE_KINDS) })

// Código de 6 dígitos con crypto (nunca Math.random). Se guarda solo su HMAC;
// si choca con otro pendiente (índice único) se genera otro.
async function issuePairingCode(filter, setExtra = {}) {
    for (let i = 0; i < 5; i++) {
        const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, "0")
        const expiresAt = new Date(Date.now() + PAIRING_TTL_MS)
        try {
            const doc = await Device.findOneAndUpdate(
                filter,
                { $set: { pairingCodeHash: pairingHash(code), pairingExpiresAt: expiresAt, ...setExtra } },
                { returnDocument: "after" }
            ).select("_id").lean()
            return doc ? { code, expiresAt, deviceId: String(doc._id) } : null
        } catch (error) {
            if (error?.code !== 11000) throw error
        }
    }
    throw new Error("No se pudo generar un código único")
}

// Alta: queda "pendiente" con un código que sirve una vez durante 10 minutos.
// El código se muestra una sola vez y no se puede volver a leer.
adminRouter.post("/admin/branches/:branchId/devices", ...ownerGuards, validId("branchId"), ownerSign("equipos"), async (req, res) => {
    const parsed = deviceCreateSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const tenantId = req.tenant.tenantId
    try {
        const branch = await Branch.findOne({ _id: req.params.branchId, tenantId, status: "active" }).select("_id").lean()
        if (!branch) return res.status(404).json({ code: "NOT_FOUND" })
        const count = await Device.countDocuments({ tenantId, branchId: branch._id, status: { $ne: "revoked" } })
        if (count >= DEVICES_PER_BRANCH) return res.status(409).json({ code: "DEVICE_LIMIT", max: DEVICES_PER_BRANCH })

        const device = await Device.create({ tenantId, branchId: branch._id, name: parsed.data.name, kind: parsed.data.kind, personal: parsed.data.personal, createdBy: req.user.uid })
        const issued = await issuePairingCode({ _id: device._id, tenantId, status: "pending" })
        await audit(req, "equipos", "ok", `nuevo equipo ${device._id}`)
        res.set("Cache-Control", "no-store")
        return res.status(201).json({ deviceId: String(device._id), code: issued.code, expiresAt: issued.expiresAt })
    } catch (error) {
        if (error?.name === "ValidationError") return res.status(400).json({ code: "VALIDATION_ERROR" })
        console.error("Admin create device 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// Código nuevo para un equipo que todavía no se emparejó (el anterior venció)
adminRouter.post("/admin/devices/:deviceId/code", ...ownerGuards, validId("deviceId"), ownerSign("equipos"), async (req, res) => {
    try {
        const issued = await issuePairingCode({ _id: req.params.deviceId, tenantId: req.tenant.tenantId, status: "pending" })
        if (!issued) return res.status(404).json({ code: "NOT_FOUND" })
        await audit(req, "equipos", "ok", `código nuevo equipo ${issued.deviceId}`)
        res.set("Cache-Control", "no-store")
        return res.status(200).json({ code: issued.code, expiresAt: issued.expiresAt })
    } catch (error) {
        console.error("Admin device code 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// Renombrar (sin clave: no cambia ningún permiso)
adminRouter.patch("/admin/devices/:deviceId", ...ownerGuards, validId("deviceId"), async (req, res) => {
    const parsed = deviceNameSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    try {
        const r = await Device.updateOne({ _id: req.params.deviceId, tenantId: req.tenant.tenantId, status: { $ne: "revoked" } }, { $set: { name: parsed.data.name } }, { runValidators: true })
        if (!r.matchedCount) return res.status(404).json({ code: "NOT_FOUND" })
        return res.status(200).json({ ok: true })
    } catch (error) {
        console.error("Admin rename device 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// Cambiar el tipo (sala ↔ caja): cambia quién puede entrar, así que va con la
// clave del dueño, queda auditado y corta la sesión del empleado que esté adentro.
adminRouter.post("/admin/devices/:deviceId/kind", ...ownerGuards, validId("deviceId"), ownerSign("equipos"), async (req, res) => {
    const parsed = deviceKindSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    try {
        const r = await Device.updateOne(
            { _id: req.params.deviceId, tenantId: req.tenant.tenantId, status: { $ne: "revoked" } },
            { $set: { kind: parsed.data.kind, staffSession: null } }
        )
        if (!r.matchedCount) return res.status(404).json({ code: "NOT_FOUND" })
        await audit(req, "equipos", "ok", `equipo ${req.params.deviceId} ahora es ${parsed.data.kind}`)
        return res.status(200).json({ ok: true })
    } catch (error) {
        console.error("Admin device kind 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// Equipo del local o celular personal: decide si se puede fichar en él cuando el dueño
// activa "fichar solo en equipos del local". Con clave y auditado.
adminRouter.post("/admin/devices/:deviceId/personal", ...ownerGuards, validId("deviceId"), ownerSign("equipos"), async (req, res) => {
    const parsed = devicePersonalSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    try {
        const r = await Device.updateOne({ _id: req.params.deviceId, tenantId: req.tenant.tenantId, status: { $ne: "revoked" } }, { $set: { personal: parsed.data.personal } })
        if (!r.matchedCount) return res.status(404).json({ code: "NOT_FOUND" })
        await audit(req, "equipos", "ok", `equipo ${req.params.deviceId} ahora es ${parsed.data.personal ? "personal de un empleado" : "del local"}`)
        return res.status(200).json({ ok: true })
    } catch (error) {
        console.error("Admin device personal 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// Revocar: credencial, llave y sesión del empleado borradas al instante.
// El siguiente pedido de esa tablet ya recibe 401 y vuelve a pedir código.
adminRouter.post("/admin/devices/:deviceId/revoke", ...ownerGuards, validId("deviceId"), ownerSign("equipos"), async (req, res) => {
    try {
        const r = await Device.updateOne(
            { _id: req.params.deviceId, tenantId: req.tenant.tenantId, status: { $ne: "revoked" } },
            { $set: { status: "revoked", revokedAt: new Date(), staffSession: null, pairingExpiresAt: null }, $unset: { credHash: 1, publicKeyJwk: 1, pairingCodeHash: 1 } }
        )
        if (!r.matchedCount) return res.status(404).json({ code: "NOT_FOUND" })
        forgetKey(req.params.deviceId)
        await audit(req, "equipos", "ok", `equipo revocado ${req.params.deviceId}`)
        return res.status(200).json({ ok: true })
    } catch (error) {
        console.error("Admin revoke device 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Plano del local: plantas, mesas, paredes y rótulos
// ═════════════════════════════════════════════════════════════════════════════
const gridInt = (max) => z.number().int().min(0).max(max)
const planKey = z.string().regex(/^[a-z0-9-]{1,24}$/)
const tableSchema = z.strictObject({
    key: planKey,
    label: line(1, 12),
    shape: z.enum(Object.keys(TABLE_SHAPES)),
    x: gridInt(PLAN.maxW), y: gridInt(PLAN.maxH),
    rot: z.union([z.literal(0), z.literal(90)]),
    seats: z.number().int().min(1).max(8),
})
const wallSchema = z.strictObject({ x1: gridInt(PLAN.maxW), y1: gridInt(PLAN.maxH), x2: gridInt(PLAN.maxW), y2: gridInt(PLAN.maxH) })
const labelSchema = z.strictObject({ x: gridInt(PLAN.maxW), y: gridInt(PLAN.maxH), text: line(1, 30) })
const floorSchema = z.strictObject({
    key: planKey,
    name: line(1, 40),
    width: z.number().int().min(PLAN.minW).max(PLAN.maxW),
    height: z.number().int().min(PLAN.minH).max(PLAN.maxH),
    tables: z.array(tableSchema).max(PLAN.tables),
    walls: z.array(wallSchema).max(PLAN.walls),
    labels: z.array(labelSchema).max(PLAN.labels),
})
const floorPlanSchema = z.strictObject({
    version: z.number().int().min(0),
    floors: z.array(floorSchema).min(1).max(PLAN.floors),
})

// Reglas que zod no ve: todo adentro del plano, mesas sin pisarse, nombres
// únicos en el local (el camarero dice "mesa 4" y tiene que ser una sola)
function planProblem(floors) {
    const floorKeys = new Set()
    const tableKeys = new Set()
    const labels = new Set()
    let totalTables = 0
    for (const f of floors) {
        if (floorKeys.has(f.key)) return "FLOOR_DUPLICATED"
        floorKeys.add(f.key)
        const boxes = []
        for (const t of f.tables) {
            if (tableKeys.has(t.key)) return "TABLE_DUPLICATED"
            tableKeys.add(t.key)
            const name = t.label.toLowerCase()
            if (labels.has(name)) return "TABLE_LABEL_DUPLICATED"
            labels.add(name)
            if (t.seats > TABLE_SHAPES[t.shape].maxSeats) return "TOO_MANY_SEATS"
            const { w, h } = tableSize(t)
            if (t.x + w > f.width || t.y + h > f.height) return "TABLE_OUT_OF_BOUNDS"
            for (const b of boxes) {
                if (t.x < b.x + b.w && b.x < t.x + w && t.y < b.y + b.h && b.y < t.y + h) return "TABLES_OVERLAP"
            }
            boxes.push({ x: t.x, y: t.y, w, h })
        }
        totalTables += f.tables.length
        for (const w of f.walls) {
            if (w.x1 > f.width || w.x2 > f.width || w.y1 > f.height || w.y2 > f.height) return "WALL_OUT_OF_BOUNDS"
            if (w.x1 === w.x2 && w.y1 === w.y2) return "WALL_EMPTY"
        }
        for (const l of f.labels) if (l.x > f.width || l.y > f.height) return "LABEL_OUT_OF_BOUNDS"
    }
    if (totalTables > PLAN.tables) return "TOO_MANY_TABLES"
    return null
}

adminRouter.get("/admin/branches/:branchId/floor-plan", ...ownerGuards, validId("branchId"), async (req, res) => {
    try {
        const tenantId = req.tenant.tenantId
        const branch = await Branch.findOne({ _id: req.params.branchId, tenantId }).select("_id").lean()
        if (!branch) return res.status(404).json({ code: "NOT_FOUND" })
        const plan = await FloorPlan.findOne({ tenantId, branchId: branch._id }).select("floors version updatedAt").lean()
        res.set("Cache-Control", "no-store")
        return res.status(200).json({
            floors: plan?.floors || [], version: plan?.version || 0, updatedAt: plan?.updatedAt || null,
            shapes: TABLE_SHAPES, limits: PLAN,
        })
    } catch (error) {
        console.error("Admin get floor plan 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

// Guardar: reemplaza el plano entero, con la clave del dueño y control de
// versión (si otro lo guardó antes, 409 y no se pisa nada).
adminRouter.put("/admin/branches/:branchId/floor-plan", ...ownerGuards, validId("branchId"), ownerSign("plano"), async (req, res) => {
    const parsed = floorPlanSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const problem = planProblem(parsed.data.floors)
    if (problem) return res.status(400).json({ code: problem })

    const tenantId = req.tenant.tenantId
    const { version, floors } = parsed.data
    try {
        const branch = await Branch.findOne({ _id: req.params.branchId, tenantId, status: "active" }).select("_id").lean()
        if (!branch) return res.status(404).json({ code: "NOT_FOUND" })

        let saved
        if (version === 0) {
            try {
                saved = await FloorPlan.create({ tenantId, branchId: branch._id, floors, version: 1, updatedBy: req.user.uid })
            } catch (error) {
                if (error?.code === 11000) return res.status(409).json({ code: "PLAN_CHANGED" })
                throw error
            }
        } else {
            saved = await FloorPlan.findOneAndUpdate(
                { tenantId, branchId: branch._id, version },
                { $set: { floors, updatedBy: req.user.uid }, $inc: { version: 1 } },
                { returnDocument: "after", runValidators: true }
            ).select("version").lean()
            if (!saved) return res.status(409).json({ code: "PLAN_CHANGED" })
        }
        const tables = floors.reduce((n, f) => n + f.tables.length, 0)
        await audit(req, "plano", "ok", `plano local ${branch._id}: ${floors.length} plantas, ${tables} mesas`)
        return res.status(200).json({ version: saved.version })
    } catch (error) {
        if (error?.name === "ValidationError") return res.status(400).json({ code: "VALIDATION_ERROR" })
        console.error("Admin save floor plan 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

module.exports = adminRouter