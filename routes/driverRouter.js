// ─────────────────────────────────────────────────────────────────────────────
// Reparto de pedidos online (módulo "delivery"). Archivo propio: un cliente sin
// repartidores no lo necesita (onlineRouter lo usa solo si existe).
//
//   Repartidor (su cuenta de Firebase, rol "repartidor", UN solo local):
//     GET  /driver/me                       su turno, sus pedidos asignados y los ajustes
//     POST /driver/shift                    disponible / pausa / fuera de turno
//     POST /driver/accept                   acepta lo asignado, en el local y con su clave
//     POST /driver/deliveries/:id/pickup    "Retirado del local" → en reparto
//     POST /driver/location                 su posición (solo con un reparto en curso)
//     POST /driver/deliveries/:id/phone     teléfono del cliente (queda registrado)
//     POST /driver/deliveries/:id/photo-signature   subida firmada de la foto (privada)
//     POST /driver/deliveries/:id/deliver   entrega con el PIN del cliente (+ foto)
//     POST /driver/deliveries/:id/absent    "No había nadie" (queda registrada la visita, con foto)
//     POST /driver/deliveries/:id/retry     vuelve a intentar él mismo (sin que la caja lo reasigne)
//     POST /driver/deliveries/:id/evidence  suma una foto de respaldo
//     POST /driver/deliveries/:id/return    lo deja en el local (firma con su clave): se desliga
//     POST /driver/deliveries/:id/defer     "Dejar para el final"
//     POST /driver/deliveries/:id/incident  incidencia (no responde, dirección, dañado…)
//     POST /driver/emergency                botón de emergencia (si el dueño lo activa)
//
//   Caja / encargado (equipo del local + clave):
//     GET  /device/delivery/drivers         repartidores del local y cuántos lleva cada uno
//     POST /device/delivery/:id/assign      asignar (caja, encargado o dueño)
//     POST /device/delivery/:id/unassign    quitar al repartidor (antes de salir)
//     POST /device/delivery/:id/retry       no había nadie → nuevo intento
//     POST /device/delivery/:id/pickup      no había nadie → lo retira el cliente en el local
//     POST /device/delivery/:id/handover    caja lo entrega en el local con el PIN del cliente
//     POST /device/delivery/:id/authorize   PIN bloqueado → el encargado autoriza la entrega
//     POST /device/delivery/:id/fail        se cierra sin entregar
//     POST /device/delivery/:id/seen        incidencias vistas
//     GET  /device/delivery/:id/photo       foto de la entrega / de la puerta
//
//   Cliente (link con token del pedido): POST /online/orders/:orderId/delivery-photo
//   Dueño: GET/PUT /admin/delivery/settings
//
// Seguridad (pensado como pentester):
// - El local y el restaurante salen SIEMPRE de la ficha del repartidor en la base
//   (no del body). Cada pedido se busca con { _id, tenantId, branchId, driver.id }.
// - PIN de entrega: 4 dígitos con crypto.randomInt, cifrado (AES-256-GCM), el
//   repartidor nunca lo ve. 5 intentos por pedido reservados de forma atómica y
//   comparación en tiempo constante; al 5.º se bloquea y decide el encargado.
// - Fotos privadas en Cloudinary (sin URL pública, sin metadatos), carpeta por
//   reparto, verificadas en el servidor y borradas a los 15 días.
// - Teléfono del cliente: solo de un pedido suyo en curso, y cada vista queda.
// - Ubicación del repartidor: solo con un reparto en curso; se borra al terminar.
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const crypto = require("crypto")
const mongoose = require("mongoose")
const { z } = require("zod")
const { rateLimit } = require("express-rate-limit")
const driverRouter = express.Router()

const Tenant = require("../models/TenantSchema")
const Branch = require("../models/BranchSchema")
const Employee = require("../models/EmployeeSchema")
const { OnlineOrder } = require("../models/OnlineOrderSchema")
const { Delivery, DriverState, DeliverySettings, ACTIVE, PLACES, INCIDENTS, PHOTO_DAYS, PIN_MAX_ATTEMPTS } = require("../models/DeliverySchema")
const verifyToken = require("../middleware/authMiddleware")
const { clientKey } = require("../middleware/rateLimitMiddleware")
const { ownerGuards, ownerSign } = require("../middleware/ownerGuard")
const { audit } = require("../middleware/requireSignature")
const { deviceAuth, requireStaff, deviceLimiter, checkEmployeePin } = require("./deviceRouter")
const cloudinary = require("../utils/cloudinary")
const online = require("./onlineRouter").internals
const mails = require("./contactRouterOnline")

const MODULES = ["delivery", "pedidos_online"]
const OBJECT_ID = /^[a-f0-9]{24}$/i
const DESK_ROLES = ["caja", "encargado", "admin"]
// Asignar o quitar repartidor y pasar a retiro en el local: cualquiera de la caja.
// Nuevo intento, no entregado y autorizar sin PIN: solo encargado o dueño.
const ASSIGN_ROLES = DESK_ROLES
const MANAGER_ROLES = ["encargado", "admin"]
const DAY = 24 * 3600e3
const TRACK_FRESH_MS = 2 * 60_000 // el cliente ve la posición si tiene menos de 2 min
const NEAR_KM = 0.8               // "está llegando"
const PHONE_GRACE_MS = 60 * 60_000 // teléfono visible hasta 1 h después de entregar

const bad = (res) => res.status(400).json({ code: "VALIDATION_ERROR" })
const fail = (res, label, error) => {
    console.error(`${label} 🔴`, error?.message)
    if (!res.headersSent) res.status(500).json({ code: "INTERNAL_ERROR" })
}
const noCtrl = (v) => !/[\u0000-\u001F\u007F]/.test(v)
const text = (max, min = 0) => z.string().trim().min(min).max(max).refine(noCtrl)
const oid = (v) => new mongoose.Types.ObjectId(String(v))
const pinSchema = z.string().regex(/^\d{4,6}$/)
const customerPinSchema = z.string().regex(/^\d{4}$/)
const pointSchema = z.strictObject({
    lat: z.number().finite().min(-90).max(90), lng: z.number().finite().min(-180).max(180), accuracy: z.number().finite().min(0).max(100_000),
})
const pointOut = (p) => (p ? { lat: Math.round(p.lat * 1e5) / 1e5, lng: Math.round(p.lng * 1e5) / 1e5, accuracyM: Math.round(p.accuracy), at: new Date() } : null)
const byKey = (limit, windowMs, keyGenerator) => rateLimit({ windowMs, limit, standardHeaders: "draft-8", legacyHeaders: false, keyGenerator, message: { code: "TOO_MANY_REQUESTS" } })
const byUser = (req) => `u:${req.user?.uid || clientKey(req)}`
const driverLimiter = byKey(240, 60_000, clientKey)
const locationLimiter = byKey(40, 60_000, byUser)      // ~1 cada 1,5 s como máximo
const pinLimiter = byKey(20, 10 * 60_000, byUser)       // intentos de PIN por repartidor (además de los 5 por pedido)
const photoLimiter = byKey(30, 10 * 60_000, byUser)
const addEvent = (id, type, note = "") => Delivery.updateOne({ _id: id }, { $push: { events: { $each: [{ type, at: new Date(), note: String(note).slice(0, 200) }], $slice: -100 } } })
const moduleOn = (t) => !!t && MODULES.every((m) => (t.modules || []).includes(m))

// ─── PIN de entrega (cifrado: el cliente lo tiene que poder ver) ─────────────
const pinKey = () => {
    const pepper = process.env.ADMIN_SIGN_PEPPER || ""
    if (pepper.length < 16) throw new Error("ADMIN_SIGN_PEPPER no configurado")
    return crypto.createHash("sha256").update(`delivery-pin-v1:${pepper}`).digest()
}
function encryptPin(pin) {
    const iv = crypto.randomBytes(12)
    const c = crypto.createCipheriv("aes-256-gcm", pinKey(), iv)
    const ct = Buffer.concat([c.update(pin, "utf8"), c.final()])
    return [iv, c.getAuthTag(), ct].map((b) => b.toString("base64url")).join(".")
}
function decryptPin(enc) {
    try {
        const [iv, tag, ct] = String(enc).split(".").map((x) => Buffer.from(x, "base64url"))
        const d = crypto.createDecipheriv("aes-256-gcm", pinKey(), iv)
        d.setAuthTag(tag)
        return Buffer.concat([d.update(ct), d.final()]).toString("utf8")
    } catch { return null }
}
const samePin = (a, b) => {
    const x = Buffer.from(String(a || "")), y = Buffer.from(String(b || ""))
    return x.length === y.length && x.length === 4 && crypto.timingSafeEqual(x, y)
}

// ─── Ajustes del dueño ───────────────────────────────────────────────────────
async function loadDeliverySettings(tenantId) {
    const s = await DeliverySettings.findOne({ tenantId }).lean()
    return {
        maxActive: s?.maxActive ?? 5, acceptRadiusM: s?.acceptRadiusM ?? 300,
        features: { checklist: false, route: true, nearNotice: false, emergency: false, tracking: true, liveMap: false, ...(s?.features || {}) },
        phones: (s?.phones || []).map((p) => ({ branchId: String(p.branchId), phone: p.phone || "" })),
    }
}
const phoneFor = (settings, branchId) => settings.phones.find((p) => p.branchId === String(branchId))?.phone || ""

// ═════════════════════════════════════════════════════════════════════════════
//  Ganchos para onlineRouter (crear el reparto, pantalla del cliente, caja)
// ═════════════════════════════════════════════════════════════════════════════
// Al aceptar un envío: se crea el reparto con su PIN (idempotente por pedido)
async function onAccepted(order) {
    const t = await Tenant.findOne({ _id: order.tenantId }).select("modules").lean()
    if (!moduleOn(t)) return {}
    let d = await Delivery.findOne({ orderId: order._id }).select("+pin.enc").lean()
    if (!d) {
        const pin = String(crypto.randomInt(0, 10000)).padStart(4, "0")
        try {
            d = (await Delivery.create({
                tenantId: order.tenantId, branchId: order.branchId, orderId: order._id, code: order.code,
                pin: { enc: encryptPin(pin), attempts: 0, locked: false },
                events: [{ type: "created", at: new Date(), note: "pedido aceptado" }],
            })).toObject()
        } catch (error) {
            if (error?.code !== 11000) throw error
            d = await Delivery.findOne({ orderId: order._id }).select("+pin.enc").lean()
        }
    }
    return { pin: decryptPin(d?.pin?.enc) }
}
const hasActive = async (orderId) => OBJECT_ID.test(String(orderId)) && !!(await Delivery.exists({ orderId: oid(orderId), status: { $in: ACTIVE } }))

// Para la pantalla de estado del cliente (ya validado su token)
const PUBLIC = { waiting: "preparing", assigned: "preparing", accepted: "preparing", on_route: "on_route", absent: "absent", returned: "returned", pickup: "pickup", delivered: "delivered", failed: "failed", cancelled: "cancelled" }
async function publicFor(order) {
    const d = await Delivery.findOne({ orderId: order._id, tenantId: order.tenantId }).select("+pin.enc").lean()
    if (!d) return null
    const settings = await loadDeliverySettings(order.tenantId)
    const status = PUBLIC[d.status] || d.status
    // Distancia del repartidor (no su punto exacto) y solo mientras lleva ESTE pedido
    let driverKm = null, driverAt = null
    if (status === "on_route" && settings.features.tracking && d.driverPoint?.at && Date.now() - new Date(d.driverPoint.at).getTime() < TRACK_FRESH_MS && order.delivery?.geo?.lat != null) {
        driverKm = Math.round(online.haversineKm(d.driverPoint, order.delivery.geo) * 10) / 10
        driverAt = d.driverPoint.at
    }
    // Mapa en vivo (extra del dueño): el punto del repartidor solo si ESTE pedido es su próxima entrega.
    // Si lleva otro antes, el cliente no ve hacia dónde va (sería ver la casa de otro cliente).
    let map = null
    if (status === "on_route" && settings.features.liveMap && d.driver?.id) {
        const fresh = d.driverPoint?.at && Date.now() - new Date(d.driverPoint.at).getTime() < TRACK_FRESH_MS
        const ahead = await Delivery.findOne({ tenantId: d.tenantId, "driver.id": d.driver.id, status: "on_route" }).sort({ sequence: 1, "times.pickedUpAt": 1 }).select("_id").lean()
        const geo = order.delivery?.geo
        const dest = geo?.lat != null && geo.verified ? { lat: geo.lat, lng: geo.lng } : null
        map = String(ahead?._id) !== String(d._id)
            ? { next: false, driver: null, dest }
            : { next: true, dest, driver: fresh ? { lat: Math.round(d.driverPoint.lat * 1e4) / 1e4, lng: Math.round(d.driverPoint.lng * 1e4) / 1e4, at: d.driverPoint.at } : null }
    }
    return {
        status, map,
        // En retiro por el local no hace falta el PIN (firma la caja): no se muestra
        pin: ["delivered", "failed", "cancelled", "pickup"].includes(d.status) ? null : decryptPin(d.pin?.enc),
        pinUsed: d.status === "delivered" && !d.outcome?.authorizedBy && d.outcome?.place !== "local",
        driverName: d.driver?.name ? String(d.driver.name).split(" ")[0] : null,
        driverKm, driverAt,
        pickedUpAt: d.times?.pickedUpAt || null, absentAt: d.absent?.at || null, deliveredAt: d.times?.deliveredAt || null,
        place: d.outcome?.place || null, receiverName: d.outcome?.place === "other" ? d.outcome.receiverName : "",
        hasPhoto: !!(d.photo?.publicId && !d.photo.deletedAt),
        // Todas las fotos del reparto (entrega, visita sin nadie, incidencias) mientras no se borren
        photos: photoList(d),
        localPhone: ["absent", "returned", "pickup", "failed"].includes(d.status) ? phoneFor(settings, d.branchId) : "",
        visits: (d.visits || []).length,
    }
}
const INCIDENT_LABEL = { no_responde: "El cliente no responde", direccion: "Dirección incorrecta", danado: "Pedido dañado", otro: "Incidencia", emergencia: "Emergencia" }
const alive = (p) => !!(p?.publicId && !p.deletedAt && new Date(p.expiresAt) > new Date())
// Todas las fotos del reparto, en el orden en que se sacaron
function photoList(d) {
    const out = []
    const add = (kind, id, label, p) => { if (alive(p)) out.push({ kind, id, label, at: p.at, expiresAt: p.expiresAt }) }
    ;(d.visits || []).forEach((v, n) => add("visit", String(v._id), `Visita ${n + 1} · no había nadie`, v.photo))
    add("absent", null, "Visita · no había nadie", d.absent?.photo) // registros anteriores a las visitas múltiples
    for (const e of d.evidence || []) add("evidence", String(e._id), e.note ? `Foto · ${e.note}` : "Foto del repartidor", e.photo)
    for (const i of d.incidents || []) add("incident", String(i._id), `Foto · ${INCIDENT_LABEL[i.kind] || "Incidencia"}`, i.photo)
    add("delivery", null, "Foto de la entrega", d.photo)
    return out.sort((a, b) => new Date(a.at) - new Date(b.at))
}
const PHOTO_KINDS = ["delivery", "visit", "evidence", "incident", "absent"]
const PHOTO_FIELDS = "photo absent.photo incidents visits evidence"
const pickPhoto = (d, kind, id) => {
    const inList = (list) => (list || []).find((x) => String(x._id) === id)?.photo
    return kind === "delivery" ? d.photo : kind === "absent" ? d.absent?.photo : kind === "visit" ? inList(d.visits) : kind === "evidence" ? inList(d.evidence) : inList(d.incidents)
}

// Para la bandeja de caja: el reparto de cada envío
async function deskFor(orderIds, tenantId) {
    if (!orderIds.length) return new Map()
    const list = await Delivery.find({ tenantId, orderId: { $in: orderIds } }).lean()
    return new Map(list.map((d) => [String(d.orderId), deskOut(d)]))
}
function deskOut(d) {
    return {
        id: String(d._id), status: d.status, attempt: d.attempt,
        driver: d.driver?.id ? { id: String(d.driver.id), name: d.driver.name } : null,
        times: d.times || {}, pinLocked: !!d.pin?.locked, pinAttempts: d.pin?.attempts || 0,
        place: d.outcome?.place || null, receiverName: d.outcome?.receiverName || "", authorizedBy: d.outcome?.authorizedBy?.name || null,
        absent: d.absent?.at ? { at: d.absent.at, note: d.absent.note || "", hasPhoto: false } : null,
        visits: (d.visits || []).map((v) => ({ at: v.at, note: v.note || "" })),
        returned: d.returned?.at ? { at: d.returned.at, by: d.returned.by?.name || "", note: d.returned.note || "" } : null,
        hasPhoto: !!(d.photo?.publicId && !d.photo.deletedAt),
        incidents: (d.incidents || []).map((i) => ({ id: String(i._id), kind: i.kind, note: i.note, at: i.at, seen: !!i.seen, hasPhoto: !!(i.photo?.publicId && !i.photo.deletedAt) })),
        photos: photoList(d),
    }
}
// Cuántos repartos piden atención en el local (suma al número de la caja)
async function attentionCount(sc) {
    const [deliveries, emergencies] = await Promise.all([
        Delivery.countDocuments({ ...sc, $or: [{ status: { $in: ["absent", "returned"] } }, { status: "on_route", "pin.locked": true }, { incidents: { $elemMatch: { seen: false } } }] }),
        DriverState.countDocuments({ ...sc, "emergency.seen": false }),
    ])
    return deliveries + emergencies
}

// ═════════════════════════════════════════════════════════════════════════════
//  Repartidor
// ═════════════════════════════════════════════════════════════════════════════
// Quién es, de qué local (UNO solo) y si el restaurante tiene el módulo
async function loadDriver(req, res, next) {
    try {
        const tenantId = req.tenant?.tenantId
        const [emp, tenant] = await Promise.all([
            Employee.findOne({ tenantId, firebaseUid: req.user.uid, role: "repartidor", active: true }).select("name branchIds").lean(),
            Tenant.findOne({ _id: tenantId, status: "active" }).select("modules name").lean(),
        ])
        if (!emp || !moduleOn(tenant)) return res.status(404).json({ code: "DELIVERY_UNAVAILABLE" })
        // Un repartidor trabaja en un solo local: el de su ficha (y tiene que estar también en su token)
        const branchIds = (emp.branchIds || []).map(String)
        if (branchIds.length !== 1 || !(req.tenant.branchIds || []).includes(branchIds[0])) return res.status(409).json({ code: "DRIVER_BRANCH" })
        const branch = await Branch.findOne({ _id: branchIds[0], tenantId, status: "active" }).select("name address timezone").lean()
        if (!branch) return res.status(409).json({ code: "DRIVER_BRANCH" })
        req.driver = { id: emp._id, name: emp.name, tenantId: oid(tenantId), branchId: branch._id, branch, tenantName: tenant.name }
        next()
    } catch (error) { return fail(res, "Repartidor", error) }
}
const driverGuards = [driverLimiter, verifyToken, verifyToken.requireRole("repartidor"), loadDriver]
const mine = (req, extra = {}) => ({ _id: req.params.id, tenantId: req.driver.tenantId, branchId: req.driver.branchId, "driver.id": req.driver.id, ...extra })
const validId = (req, res, next) => (OBJECT_ID.test(req.params.id || "") ? next() : res.status(404).json({ code: "NOT_FOUND" }))
const me = (req) => ({ id: req.driver.id, name: req.driver.name })

// Lo que ve el repartidor de cada pedido (sin PIN, sin teléfono, sin email)
function driverOut(d, o) {
    return {
        id: String(d._id), code: d.code, status: d.status, sequence: d.sequence, attempt: d.attempt,
        pinLocked: !!d.pin?.locked, pinLeft: Math.max(0, PIN_MAX_ATTEMPTS - (d.pin?.attempts || 0)),
        times: d.times || {}, checklistOk: !!d.checklistOk, deferredAt: d.times?.deferredAt || null,
        readyAt: o?.readyMarkedAt || o?.readyAt || null,
        absentAt: d.status === "absent" ? d.absent?.at || null : null, visits: (d.visits || []).length,
        photos: photoList(d).length,
        customerName: String(o?.customer?.name || "").split(" ")[0],
        address: o?.delivery ? { street: o.delivery.street, floor: o.delivery.floor || "", city: o.delivery.city, postalCode: o.delivery.postalCode || "", notes: o.delivery.notes || "" } : null,
        point: o?.delivery?.geo?.lat != null ? { lat: o.delivery.geo.lat, lng: o.delivery.geo.lng, verified: !!o.delivery.geo.verified } : null,
        notes: o?.notes || "",
        lines: (o?.lines || []).filter((l) => !(l.kind === "item" && l.setRef)).map((l) => ({ qty: l.qty, name: l.name, kind: l.kind, options: (l.options || []).map((x) => x.name).filter(Boolean) })),
        incidents: (d.incidents || []).length,
    }
}

driverRouter.get("/driver/me", ...driverGuards, async (req, res) => {
    try {
        const r = req.driver
        // Latido: la pantalla del repartidor pregunta cada 10 s. Sin latido, pasa a "fuera" (ver staleDrivers)
        await DriverState.updateOne({ tenantId: r.tenantId, employeeId: r.id }, { $set: { lastSeenAt: new Date() } })
        const [state, settings, list, today] = await Promise.all([
            DriverState.findOne({ tenantId: r.tenantId, employeeId: r.id }).lean(),
            loadDeliverySettings(r.tenantId),
            Delivery.find({ tenantId: r.tenantId, branchId: r.branchId, "driver.id": r.id, status: { $in: ["assigned", "accepted", "on_route", "absent"] } }).sort({ sequence: 1, createdAt: 1 }).limit(20).lean(),
            Delivery.find({ tenantId: r.tenantId, "driver.id": r.id, status: { $in: ["delivered", "returned", "pickup", "failed"] }, updatedAt: { $gt: new Date(Date.now() - 18 * 3600e3) } }).select("code status times outcome.place absent.at").sort({ updatedAt: -1 }).limit(60).lean(),
        ])
        const orders = await OnlineOrder.find({ _id: { $in: list.map((d) => d.orderId) }, tenantId: r.tenantId }).select("customer.name delivery notes lines readyAt readyMarkedAt").lean()
        const byId = new Map(orders.map((o) => [String(o._id), o]))
        const branchCfg = online.branchCfg(await online.loadSettings(r.tenantId), r.branchId)
        res.set("Cache-Control", "no-store")
        return res.status(200).json({
            driver: { name: r.name }, branch: { id: String(r.branch._id), name: r.branch.name, address: [r.branch.address?.street, r.branch.address?.city].filter(Boolean).join(", "), timezone: r.branch.timezone || "UTC", point: branchCfg.origin },
            state: { status: state?.status || "off", since: state?.since || null },
            settings: { maxActive: settings.maxActive, acceptRadiusM: branchCfg.origin ? settings.acceptRadiusM : 0, features: settings.features },
            deliveries: list.map((d) => driverOut(d, byId.get(String(d.orderId)))),
            today: today.map((d) => ({ code: d.code, status: d.status, place: d.outcome?.place || null, at: d.times?.deliveredAt || d.returned?.at || d.absent?.at || null })),
        })
    } catch (error) { return fail(res, "Repartidor me", error) }
})

// Turno: disponible / pausa / fuera. No puede irse con pedidos en la mano.
const shiftSchema = z.strictObject({ status: z.enum(["available", "paused", "off"]) })
driverRouter.post("/driver/shift", ...driverGuards, async (req, res) => {
    const parsed = shiftSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const r = req.driver
        if (parsed.data.status === "off" && (await Delivery.exists({ tenantId: r.tenantId, "driver.id": r.id, status: { $in: ["accepted", "on_route", "absent"] } }))) return res.status(409).json({ code: "HAS_DELIVERIES" })
        await DriverState.updateOne(
            { tenantId: r.tenantId, employeeId: r.id },
            { $set: { branchId: r.branchId, name: r.name, status: parsed.data.status, since: new Date(), lastSeenAt: new Date(), ...(parsed.data.status === "off" ? { point: null } : {}) } },
            { upsert: true }
        )
        return res.status(200).json({ ok: true, status: parsed.data.status })
    } catch (error) { return fail(res, "Repartidor turno", error) }
})

// Acepta lo que le asignaron: en el local (si el dueño cargó su ubicación) y con su clave
const acceptSchema = z.strictObject({ ids: z.array(z.string().regex(OBJECT_ID)).min(1).max(6), pin: pinSchema, point: pointSchema.optional() })
driverRouter.post("/driver/accept", pinLimiter, ...driverGuards, async (req, res) => {
    const parsed = acceptSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const r = req.driver
        const check = await checkEmployeePin(r.id, r.tenantId, parsed.data.pin)
        if (!check.ok) return res.status(check.status).json(check.body)
        const settings = await loadDeliverySettings(r.tenantId)
        const origin = online.branchCfg(await online.loadSettings(r.tenantId), r.branchId).origin
        // "Siempre en el local": la ubicación la da el móvil (se puede falsear: es un control más, no el único)
        if (origin && settings.acceptRadiusM > 0) {
            const p = parsed.data.point
            if (!p) return res.status(409).json({ code: "LOCATION_REQUIRED" })
            const m = online.haversineKm(origin, p) * 1000
            if (m > settings.acceptRadiusM + Math.min(p.accuracy, 150)) return res.status(409).json({ code: "NOT_AT_LOCAL", distanceM: Math.round(m) })
        }
        const now = new Date()
        const ids = [...new Set(parsed.data.ids)].map(oid)
        const out = await Delivery.updateMany(
            { _id: { $in: ids }, tenantId: r.tenantId, branchId: r.branchId, "driver.id": r.id, status: "assigned" },
            { $set: { status: "accepted", "times.acceptedAt": now }, $push: { events: { type: "accepted", at: now, note: r.name } } }
        )
        await DriverState.updateOne({ tenantId: r.tenantId, employeeId: r.id }, { $set: { lastSeenAt: now } })
        console.info(`Reparto · ${r.name} aceptó ${out.modifiedCount}`)
        return res.status(200).json({ accepted: out.modifiedCount })
    } catch (error) { return fail(res, "Repartidor aceptar", error) }
})

// Retirado del local → en reparto (con el checklist de bultos si el dueño lo activó)
const pickupSchema = z.strictObject({ checklistOk: z.boolean().optional() })
driverRouter.post("/driver/deliveries/:id/pickup", ...driverGuards, validId, async (req, res) => {
    const parsed = pickupSchema.safeParse(req.body || {})
    if (!parsed.success) return bad(res)
    try {
        const settings = await loadDeliverySettings(req.driver.tenantId)
        if (settings.features.checklist && parsed.data.checklistOk !== true) return res.status(409).json({ code: "CHECKLIST_REQUIRED" })
        const now = new Date()
        const d = await Delivery.findOneAndUpdate(
            mine(req, { status: "accepted" }),
            { $set: { status: "on_route", "times.pickedUpAt": now, checklistOk: !!parsed.data.checklistOk }, $push: { events: { type: "picked_up", at: now, note: req.driver.name } } },
            { returnDocument: "after" }
        ).select("+pin.enc").lean()
        if (!d) return res.status(409).json({ code: "DELIVERY_CHANGED" })
        // El pedido sale de cocina: queda "listo" en la bandeja y el cliente recibe "en camino" con su PIN
        await OnlineOrder.updateOne({ _id: d.orderId, tenantId: d.tenantId, status: "accepted" }, { $set: { status: "ready", readyAt: now } })
        mailOrder(d, "on_route", { pin: decryptPin(d.pin?.enc), driverName: String(req.driver.name).split(" ")[0] })
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Repartidor retiro", error) }
})

// Posición: solo con algún reparto en curso (fuera de eso no se rastrea a nadie)
const locationSchema = z.strictObject({ point: pointSchema })
driverRouter.post("/driver/location", locationLimiter, ...driverGuards, async (req, res) => {
    const parsed = locationSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const r = req.driver
        const routes = await Delivery.find({ tenantId: r.tenantId, branchId: r.branchId, "driver.id": r.id, status: "on_route" }).select("_id orderId times.nearAt").lean()
        if (!routes.length) return res.status(409).json({ code: "NOT_ON_ROUTE" })
        const point = pointOut(parsed.data.point)
        await Promise.all([
            Delivery.updateMany({ _id: { $in: routes.map((d) => d._id) } }, { $set: { driverPoint: point } }),
            DriverState.updateOne({ tenantId: r.tenantId, employeeId: r.id }, { $set: { point, lastSeenAt: new Date() } }),
        ])
        // "Tu pedido está llegando" (una vez por pedido, si el dueño lo activó)
        const settings = await loadDeliverySettings(r.tenantId)
        if (settings.features.nearNotice) {
            const orders = await OnlineOrder.find({ _id: { $in: routes.filter((d) => !d.times?.nearAt).map((d) => d.orderId) } }).select("delivery.geo").lean()
            for (const o of orders) {
                if (o.delivery?.geo?.lat == null || online.haversineKm(point, o.delivery.geo) > NEAR_KM) continue
                const d = await Delivery.findOneAndUpdate({ orderId: o._id, status: "on_route", "times.nearAt": null }, { $set: { "times.nearAt": new Date() } }, { returnDocument: "after" }).lean()
                if (d) mailOrder(d, "near", { driverName: String(r.name).split(" ")[0] })
            }
        }
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Repartidor posición", error) }
})

// Teléfono del cliente: solo de un pedido suyo en curso (o recién entregado), y queda registrado
driverRouter.post("/driver/deliveries/:id/phone", byKey(30, 10 * 60_000, byUser), ...driverGuards, validId, async (req, res) => {
    try {
        const d = await Delivery.findOne(mine(req)).select("status orderId times").lean()
        if (!d) return res.status(404).json({ code: "NOT_FOUND" })
        const recent = d.status === "delivered" && d.times?.deliveredAt && Date.now() - new Date(d.times.deliveredAt).getTime() < PHONE_GRACE_MS
        if (!["accepted", "on_route"].includes(d.status) && !recent) return res.status(409).json({ code: "DELIVERY_CHANGED" })
        const o = await OnlineOrder.findOne({ _id: d.orderId, tenantId: req.driver.tenantId }).select("customer.phone").lean()
        await Delivery.updateOne({ _id: d._id }, { $push: { phoneViews: { $each: [{ at: new Date(), by: req.driver.name }], $slice: -50 } } })
        res.set("Cache-Control", "no-store")
        return res.status(200).json({ phone: o?.customer?.phone || "" })
    } catch (error) { return fail(res, "Repartidor teléfono", error) }
})

// Subida firmada de una foto privada (carpeta propia de este reparto)
const section = (d) => `deliveries/${String(d._id)}`
driverRouter.post("/driver/deliveries/:id/photo-signature", photoLimiter, ...driverGuards, validId, async (req, res) => {
    try {
        if (!cloudinary.enabled()) return res.status(503).json({ code: "PHOTOS_DISABLED" })
        const d = await Delivery.findOne(mine(req, { status: { $in: ["on_route", "absent"] } })).select("_id").lean()
        if (!d) return res.status(404).json({ code: "NOT_FOUND" })
        const sig = cloudinary.privateUploadSignature(req.driver.tenantId, section(d))
        res.set("Cache-Control", "no-store")
        return res.status(200).json({ uploadUrl: sig.uploadUrl, fields: sig.fields, maxBytes: sig.maxBytes, formats: sig.formats })
    } catch (error) { return fail(res, "Repartidor firma foto", error) }
})
async function checkPhoto(tenantId, d, publicId) {
    if (!publicId) return { photo: null }
    const v = await cloudinary.verifyPrivateUpload(tenantId, section(d), publicId)
    if (v.error) return { error: v.error }
    return { photo: { publicId: v.image.publicId, version: v.image.version, format: v.image.format, at: new Date(), expiresAt: new Date(Date.now() + PHOTO_DAYS * DAY), deletedAt: null } }
}
const photoId = z.string().max(200).regex(/^[a-z0-9/_-]+$/i).optional()

// Entrega: SIEMPRE con el PIN del cliente. En recepción, puerta o a otra persona, con foto.
const deliverSchema = z.strictObject({
    pin: customerPinSchema, place: z.enum(["hand", "reception", "door", "other"]),
    receiverName: text(80).optional().default(""), note: text(200).optional().default(""),
    photoId, point: pointSchema.optional(),
}).refine((v) => v.place === "hand" || !!v.photoId, "Foto").refine((v) => v.place !== "other" || v.receiverName.length >= 2, "Quién lo recibió")
driverRouter.post("/driver/deliveries/:id/deliver", pinLimiter, ...driverGuards, validId, async (req, res) => {
    const parsed = deliverSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const v = parsed.data
        const cur = await Delivery.findOne(mine(req, { status: "on_route" })).select("_id pin.locked").lean()
        if (!cur) return res.status(404).json({ code: "NOT_FOUND" })
        if (cur.pin?.locked) return res.status(423).json({ code: "PIN_LOCKED" })
        // La foto primero: una foto mal subida no gasta intentos de PIN
        const ph = await checkPhoto(req.driver.tenantId, cur, v.photoId)
        if (ph.error) return res.status(400).json({ code: ph.error })
        // Intento reservado de forma atómica (en paralelo no se pueden probar más de 5)
        const slot = await Delivery.findOneAndUpdate(
            mine(req, { status: "on_route", "pin.locked": false, "pin.attempts": { $lt: PIN_MAX_ATTEMPTS } }),
            { $inc: { "pin.attempts": 1 } },
            { returnDocument: "after" }
        ).select("+pin.enc").lean()
        if (!slot) return res.status(423).json({ code: "PIN_LOCKED" })
        if (!samePin(decryptPin(slot.pin.enc), v.pin)) {
            const left = PIN_MAX_ATTEMPTS - slot.pin.attempts
            if (left <= 0) {
                await Delivery.updateOne({ _id: slot._id }, { $set: { "pin.locked": true } })
                await addEvent(slot._id, "pin_locked", req.driver.name)
                return res.status(423).json({ code: "PIN_LOCKED" })
            }
            return res.status(401).json({ code: "PIN_WRONG", remaining: left })
        }
        const now = new Date()
        const d = await Delivery.findOneAndUpdate(
            mine(req, { status: "on_route" }),
            {
                $set: {
                    status: "delivered", "times.deliveredAt": now, driverPoint: null, photo: ph.photo,
                    outcome: { place: v.place, receiverName: v.place === "other" ? v.receiverName : "", note: v.note, by: me(req), authorizedBy: null, at: now, point: pointOut(v.point) },
                },
                $push: { events: { type: "delivered", at: now, note: `${v.place} · ${req.driver.name}` } },
            },
            { returnDocument: "after" }
        ).lean()
        if (!d) return res.status(409).json({ code: "DELIVERY_CHANGED" })
        await afterDelivered(d, req.driver.name)
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Repartidor entrega", error) }
})
async function afterDelivered(d, byName) {
    await online.completeOrder({ _id: d.orderId, tenantId: d.tenantId }, byName)
    mailOrder(d, "delivered", { place: d.outcome?.place, receiverName: d.outcome?.receiverName || "" })
    await clearDriverPoint(d.tenantId, d.driver?.id)
}
// Sin más repartos en curso: deja de guardarse su posición
async function clearDriverPoint(tenantId, driverId) {
    if (!driverId) return
    if (!(await Delivery.exists({ tenantId, "driver.id": driverId, status: "on_route" }))) await DriverState.updateOne({ tenantId, employeeId: driverId }, { $set: { point: null } })
}

// No había nadie: queda registro (hora, punto y foto opcional) y vuelve al encargado
const absentSchema = z.strictObject({ note: text(200).optional().default(""), photoId, point: pointSchema.optional() })
driverRouter.post("/driver/deliveries/:id/absent", photoLimiter, ...driverGuards, validId, async (req, res) => {
    const parsed = absentSchema.safeParse(req.body || {})
    if (!parsed.success) return bad(res)
    try {
        const cur = await Delivery.findOne(mine(req, { status: "on_route" })).select("_id visits").lean()
        if (!cur) return res.status(404).json({ code: "NOT_FOUND" })
        if ((cur.visits || []).length >= 10) return res.status(409).json({ code: "TOO_MANY_VISITS" })
        const ph = await checkPhoto(req.driver.tenantId, cur, parsed.data.photoId)
        if (ph.error) return res.status(400).json({ code: ph.error })
        const now = new Date()
        const d = await Delivery.findOneAndUpdate(
            mine(req, { status: "on_route" }),
            {
                $set: { status: "absent", "times.absentAt": now, driverPoint: null, absent: { at: now, note: parsed.data.note, point: pointOut(parsed.data.point), photo: null } },
                $push: { visits: { at: now, note: parsed.data.note, point: pointOut(parsed.data.point), photo: ph.photo }, events: { type: "absent", at: now, note: req.driver.name } },
            },
            { returnDocument: "after" }
        ).select("+pin.enc").lean()
        if (!d) return res.status(409).json({ code: "DELIVERY_CHANGED" })
        const settings = await loadDeliverySettings(d.tenantId)
        mailOrder(d, "absent", { pin: decryptPin(d.pin?.enc), at: now, localPhone: phoneFor(settings, d.branchId) })
        await clearDriverPoint(d.tenantId, d.driver?.id)
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Repartidor ausente", error) }
})

// Volver a intentar: el repartidor mismo, sin que la caja lo reasigne
driverRouter.post("/driver/deliveries/:id/retry", ...driverGuards, validId, async (req, res) => {
    try {
        const now = new Date()
        const d = await Delivery.findOneAndUpdate(
            mine(req, { status: "absent", attempt: { $lt: 10 } }),
            { $set: { status: "on_route", "times.nearAt": null }, $inc: { attempt: 1 }, $push: { events: { type: "driver_retry", at: now, note: req.driver.name } } },
            { returnDocument: "after" }
        ).lean()
        if (!d) return res.status(409).json({ code: "DELIVERY_CHANGED" })
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Repartidor reintento", error) }
})

// Foto de respaldo en cualquier momento del reparto (también después de "no había nadie")
const evidenceSchema = z.strictObject({ photoId: z.string().max(200).regex(/^[a-z0-9/_-]+$/i), note: text(80).optional().default(""), point: pointSchema.optional() })
driverRouter.post("/driver/deliveries/:id/evidence", photoLimiter, ...driverGuards, validId, async (req, res) => {
    const parsed = evidenceSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const cur = await Delivery.findOne(mine(req, { status: { $in: ["on_route", "absent"] } })).select("_id evidence").lean()
        if (!cur) return res.status(404).json({ code: "NOT_FOUND" })
        if ((cur.evidence || []).length >= 20) return res.status(409).json({ code: "TOO_MANY_PHOTOS" })
        const ph = await checkPhoto(req.driver.tenantId, cur, parsed.data.photoId)
        if (ph.error || !ph.photo) return res.status(400).json({ code: ph.error || "IMAGE_INVALID" })
        await Delivery.updateOne({ _id: cur._id }, { $push: { evidence: { at: new Date(), note: parsed.data.note, point: pointOut(parsed.data.point), photo: ph.photo } } })
        await addEvent(cur._id, "evidence", req.driver.name)
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Repartidor foto de respaldo", error) }
})

// Lo deja en el local: en el local (GPS si el dueño cargó la ubicación) y con su clave. Se desliga.
const returnSchema = z.strictObject({ pin: pinSchema, note: text(200).optional().default(""), point: pointSchema.optional() })
driverRouter.post("/driver/deliveries/:id/return", pinLimiter, ...driverGuards, validId, async (req, res) => {
    const parsed = returnSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const r = req.driver
        const check = await checkEmployeePin(r.id, r.tenantId, parsed.data.pin)
        if (!check.ok) return res.status(check.status).json(check.body)
        const settings = await loadDeliverySettings(r.tenantId)
        const origin = online.branchCfg(await online.loadSettings(r.tenantId), r.branchId).origin
        if (origin && settings.acceptRadiusM > 0) {
            const p = parsed.data.point
            if (!p) return res.status(409).json({ code: "LOCATION_REQUIRED" })
            const m = online.haversineKm(origin, p) * 1000
            if (m > settings.acceptRadiusM + Math.min(p.accuracy, 150)) return res.status(409).json({ code: "NOT_AT_LOCAL", distanceM: Math.round(m) })
        }
        const now = new Date()
        const d = await Delivery.findOneAndUpdate(
            mine(req, { status: { $in: ["absent", "on_route"] } }),
            { $set: { status: "returned", driverPoint: null, returned: { at: now, by: me(req), note: parsed.data.note, point: pointOut(parsed.data.point) } }, $push: { events: { type: "returned", at: now, note: `${r.name}${parsed.data.note ? ` · ${parsed.data.note}` : ""}` } } },
            { returnDocument: "after" }
        ).lean()
        if (!d) return res.status(409).json({ code: "DELIVERY_CHANGED" })
        await clearDriverPoint(d.tenantId, r.id)
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Repartidor deja en el local", error) }
})

// Orden en que el repartidor va a entregar (lo arma su pantalla: por cercanía o por hora).
// Sirve para el mapa del cliente: solo el próximo pedido ve al repartidor.
driverRouter.post("/driver/sequence", byKey(30, 60_000, byUser), ...driverGuards, async (req, res) => {
    const parsed = z.strictObject({ ids: z.array(z.string().regex(OBJECT_ID)).min(1).max(12) }).safeParse(req.body)
    if (!parsed.success || new Set(parsed.data.ids).size !== parsed.data.ids.length) return bad(res)
    try {
        const r = req.driver
        await Delivery.bulkWrite(parsed.data.ids.map((id, i) => ({
            updateOne: { filter: { _id: oid(id), tenantId: r.tenantId, branchId: r.branchId, "driver.id": r.id, status: { $in: ["accepted", "on_route"] } }, update: { $set: { sequence: i + 1 } } },
        })))
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Repartidor orden", error) }
})

// Dejar para el final de su ruta
driverRouter.post("/driver/deliveries/:id/defer", ...driverGuards, validId, async (req, res) => {
    try {
        const r = req.driver
        const last = await Delivery.findOne({ tenantId: r.tenantId, "driver.id": r.id, status: { $in: ["accepted", "on_route"] } }).sort({ sequence: -1 }).select("sequence").lean()
        const d = await Delivery.findOneAndUpdate(mine(req, { status: { $in: ["accepted", "on_route"] } }), { $set: { sequence: (last?.sequence || 0) + 1, "times.deferredAt": new Date() }, $push: { events: { type: "deferred", at: new Date(), note: r.name } } }, { returnDocument: "after" }).lean()
        if (!d) return res.status(404).json({ code: "NOT_FOUND" })
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Repartidor dejar al final", error) }
})

// Incidencia (no responde, dirección, dañado, otro): avisa a la caja, no cambia el estado
const incidentSchema = z.strictObject({ kind: z.enum(INCIDENTS.filter((k) => k !== "emergencia")), note: text(200).optional().default(""), photoId, point: pointSchema.optional() })
    .refine((v) => v.kind !== "otro" || v.note.length >= 3, "Detalle")
driverRouter.post("/driver/deliveries/:id/incident", photoLimiter, ...driverGuards, validId, async (req, res) => {
    const parsed = incidentSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const cur = await Delivery.findOne(mine(req, { status: { $in: ["accepted", "on_route", "absent"] } })).select("_id incidents").lean()
        if (!cur) return res.status(404).json({ code: "NOT_FOUND" })
        if ((cur.incidents || []).length >= 20) return res.status(409).json({ code: "TOO_MANY_INCIDENTS" })
        const ph = await checkPhoto(req.driver.tenantId, cur, parsed.data.photoId)
        if (ph.error) return res.status(400).json({ code: ph.error })
        await Delivery.updateOne({ _id: cur._id }, { $push: { incidents: { kind: parsed.data.kind, note: parsed.data.note, at: new Date(), point: pointOut(parsed.data.point), photo: ph.photo, seen: false } } })
        await addEvent(cur._id, `incident_${parsed.data.kind}`, req.driver.name)
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Repartidor incidencia", error) }
})

// Emergencia: avisa a la caja con su ubicación (si el dueño activó el botón)
driverRouter.post("/driver/emergency", byKey(6, 10 * 60_000, byUser), ...driverGuards, async (req, res) => {
    const parsed = z.strictObject({ point: pointSchema.optional() }).safeParse(req.body || {})
    if (!parsed.success) return bad(res)
    try {
        const settings = await loadDeliverySettings(req.driver.tenantId)
        if (!settings.features.emergency) return res.status(404).json({ code: "NOT_FOUND" })
        const r = req.driver
        await DriverState.updateOne(
            { tenantId: r.tenantId, employeeId: r.id },
            { $set: { branchId: r.branchId, name: r.name, emergency: { at: new Date(), point: pointOut(parsed.data.point), seen: false } } },
            { upsert: true }
        )
        console.warn(`Reparto · EMERGENCIA · ${r.name}`)
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Repartidor emergencia", error) }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Caja / encargado
// ═════════════════════════════════════════════════════════════════════════════
const needsDeliveryDevice = (req, res, next) => (MODULES.every((m) => (req.restaurant?.modules || []).includes(m)) ? next() : res.status(404).json({ code: "DELIVERY_UNAVAILABLE" }))
const desk = [deviceLimiter, deviceAuth, requireStaff(DESK_ROLES), needsDeliveryDevice]
const sc = (req) => ({ tenantId: oid(req.device.tenantId), branchId: oid(req.device.branchId) })
const staffWho = (req) => ({ id: oid(req.staff.id), name: req.staff.name })
async function staffPin(req, res, pin, roles = DESK_ROLES) {
    if (!roles.includes(req.staff.role)) { res.status(403).json({ code: "FORBIDDEN" }); return false }
    const check = await checkEmployeePin(req.staff.id, req.device.tenantId, pin)
    if (!check.ok) { res.status(check.status).json(check.body); return false }
    return true
}
const deskFind = (req, extra = {}) => ({ _id: req.params.id, ...sc(req), ...extra })

// Repartidores del local: turno, cuántos pedidos lleva y si alguno pidió ayuda
driverRouter.get("/device/delivery/drivers", ...desk, async (req, res) => {
    try {
        const s = sc(req)
        await staleDrivers(s)
        const [emps, states, busy, settings] = await Promise.all([
            Employee.find({ tenantId: s.tenantId, role: "repartidor", active: true, branchIds: s.branchId }).select("name branchIds").sort({ name: 1 }).limit(100).lean(),
            DriverState.find({ tenantId: s.tenantId, branchId: s.branchId }).lean(),
            Delivery.find({ ...s, status: { $in: ["assigned", "accepted", "on_route", "absent"] } }).select("driver.id status").limit(600).lean(),
            loadDeliverySettings(s.tenantId),
        ])
        const st = new Map(states.map((x) => [String(x.employeeId), x]))
        const n = new Map()
        for (const d of busy) {
            const k = String(d.driver?.id), c = n.get(k) || { n: 0, onRoute: 0 }
            c.n++; if (d.status === "on_route") c.onRoute++
            n.set(k, c)
        }
        res.set("Cache-Control", "no-store")
        return res.status(200).json({
            maxActive: settings.maxActive,
            drivers: emps.filter((e) => (e.branchIds || []).length === 1).map((e) => {
                const x = st.get(String(e._id))
                return {
                    id: String(e._id), name: e.name, status: x?.status || "off", lastSeenAt: x?.lastSeenAt || null,
                    online: !!x?.lastSeenAt && Date.now() - new Date(x.lastSeenAt).getTime() < STALE_MS,
                    active: n.get(String(e._id))?.n || 0, onRoute: n.get(String(e._id))?.onRoute || 0,
                    emergency: x?.emergency?.at && !x.emergency.seen ? { at: x.emergency.at, point: x.emergency.point ? { lat: x.emergency.point.lat, lng: x.emergency.point.lng } : null } : null,
                }
            }),
        })
    } catch (error) { return fail(res, "Reparto repartidores", error) }
})

// Asignar (caja, encargado o dueño): repartidor del local, en turno y con lugar
const assignSchema = z.strictObject({ driverId: z.string().regex(OBJECT_ID), pin: pinSchema })
driverRouter.post("/device/delivery/:id/assign", ...desk, validId, async (req, res) => {
    const parsed = assignSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        if (!(await staffPin(req, res, parsed.data.pin, ASSIGN_ROLES))) return
        const s = sc(req)
        const emp = await Employee.findOne({ _id: parsed.data.driverId, tenantId: s.tenantId, role: "repartidor", active: true, branchIds: s.branchId }).select("name branchIds").lean()
        if (!emp || (emp.branchIds || []).length !== 1) return res.status(404).json({ code: "DRIVER_NOT_FOUND" })
        await staleDrivers(s)
        const state = await DriverState.findOne({ tenantId: s.tenantId, employeeId: emp._id }).select("status lastSeenAt").lean()
        if (state?.status !== "available") return res.status(409).json({ code: "DRIVER_NOT_AVAILABLE" })
        // Disponible pero sin señal (lleva pedidos y no responde): no se le suma otro
        if (!state.lastSeenAt || Date.now() - new Date(state.lastSeenAt).getTime() >= STALE_MS) return res.status(409).json({ code: "DRIVER_OFFLINE" })
        const settings = await loadDeliverySettings(s.tenantId)
        const load = await Delivery.countDocuments({ ...s, "driver.id": emp._id, status: { $in: ["assigned", "accepted", "on_route", "absent"] } })
        if (load >= settings.maxActive) return res.status(409).json({ code: "DRIVER_FULL", maxActive: settings.maxActive })
        const now = new Date()
        // También un pedido que volvió al local: se le da otra vuelta con otro (o el mismo) repartidor
        const cur = await Delivery.findOne(deskFind(req, { status: { $in: ["waiting", "assigned", "returned"] } })).select("status").lean()
        if (!cur) return res.status(409).json({ code: "DELIVERY_CHANGED" })
        const again = cur.status === "returned"
        const d = await Delivery.findOneAndUpdate(
            deskFind(req, { status: cur.status }),
            {
                $set: {
                    status: "assigned", driver: { id: emp._id, name: emp.name }, assignedBy: staffWho(req), "times.assignedAt": now, sequence: load + 1,
                    ...(again ? { "times.pickedUpAt": null, "times.nearAt": null, "times.deferredAt": null, "times.acceptedAt": null } : {}),
                },
                ...(again ? { $inc: { attempt: 1 } } : {}),
                $push: { events: { type: again ? "reassigned" : "assigned", at: now, note: `${emp.name} · ${req.staff.name}` } },
            },
            { returnDocument: "after" }
        ).lean()
        if (!d) return res.status(409).json({ code: "DELIVERY_CHANGED" })
        return res.status(200).json({ delivery: deskOut(d) })
    } catch (error) { return fail(res, "Reparto asignar", error) }
})

const pinOnly = z.strictObject({ pin: pinSchema })
// Quitar al repartidor (antes de que salga)
driverRouter.post("/device/delivery/:id/unassign", ...desk, validId, async (req, res) => {
    const parsed = pinOnly.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        if (!(await staffPin(req, res, parsed.data.pin, ASSIGN_ROLES))) return
        const d = await Delivery.findOneAndUpdate(deskFind(req, { status: { $in: ["assigned", "accepted"] } }), { $set: { status: "waiting", driver: null }, $push: { events: { type: "unassigned", at: new Date(), note: req.staff.name } } }, { returnDocument: "after" }).lean()
        if (!d) return res.status(409).json({ code: "DELIVERY_CHANGED" })
        return res.status(200).json({ delivery: deskOut(d) })
    } catch (error) { return fail(res, "Reparto quitar", error) }
})

// No había nadie → nuevo intento (vuelve a "esperando repartidor")
driverRouter.post("/device/delivery/:id/retry", ...desk, validId, async (req, res) => {
    const parsed = pinOnly.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        if (!(await staffPin(req, res, parsed.data.pin, MANAGER_ROLES))) return
        const d = await Delivery.findOneAndUpdate(
            deskFind(req, { status: { $in: ["absent", "returned"] }, attempt: { $lt: 10 } }),
            { $set: { status: "waiting", driver: null, "times.pickedUpAt": null, "times.nearAt": null }, $inc: { attempt: 1 }, $push: { events: { type: "retry", at: new Date(), note: req.staff.name } } },
            { returnDocument: "after" }
        ).lean()
        if (!d) return res.status(409).json({ code: "DELIVERY_CHANGED" })
        return res.status(200).json({ delivery: deskOut(d) })
    } catch (error) { return fail(res, "Reparto reintento", error) }
})

// El cliente lo pasa a buscar por el local (con el mismo PIN). Lo puede marcar cualquiera de la caja.
driverRouter.post("/device/delivery/:id/pickup", ...desk, validId, async (req, res) => {
    const parsed = pinOnly.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        if (!(await staffPin(req, res, parsed.data.pin, DESK_ROLES))) return
        const d = await Delivery.findOneAndUpdate(
            deskFind(req, { status: { $in: ["absent", "returned", "waiting"] } }),
            { $set: { status: "pickup", driver: null }, $push: { events: { type: "to_pickup", at: new Date(), note: req.staff.name } } },
            { returnDocument: "after" }
        ).select("+pin.enc").lean()
        if (!d) return res.status(409).json({ code: "DELIVERY_CHANGED" })
        const settings = await loadDeliverySettings(d.tenantId)
        mailOrder(d, "pickup", { localPhone: phoneFor(settings, d.branchId) })
        return res.status(200).json({ delivery: deskOut(d) })
    } catch (error) { return fail(res, "Reparto a retiro", error) }
})

// Caja lo entrega en el local: PIN del cliente (5 intentos) + clave de quien entrega
// Entrega en el local de un envío que no se pudo entregar: SIN el PIN del cliente.
// El cliente pidió envío y no estaba: no se lo expone a buscar un PIN en el mostrador.
// Firma quien entrega (caja, encargado o dueño) con su clave; queda quién y a quién.
const handoverSchema = z.strictObject({ pin: pinSchema, receiverName: text(80).optional().default("") })
driverRouter.post("/device/delivery/:id/handover", ...desk, validId, async (req, res) => {
    const parsed = handoverSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        if (!(await staffPin(req, res, parsed.data.pin))) return
        const now = new Date()
        const d = await Delivery.findOneAndUpdate(
            deskFind(req, { status: "pickup" }),
            {
                $set: { status: "delivered", "times.deliveredAt": now, driverPoint: null, outcome: { place: "local", receiverName: parsed.data.receiverName, note: "Entregado en el local con la firma de quien atendió", by: staffWho(req), authorizedBy: staffWho(req), at: now, point: null } },
                $push: { events: { type: "delivered", at: now, note: `local · ${req.staff.name}${parsed.data.receiverName ? ` · retiró ${parsed.data.receiverName}` : ""}` } },
            },
            { returnDocument: "after" }
        ).lean()
        if (!d) return res.status(409).json({ code: "DELIVERY_CHANGED" })
        await audit(req, "delivery", "ok", `entregado en el local · #${d.code} · ${req.staff.name}${parsed.data.receiverName ? ` · retiró ${parsed.data.receiverName}` : ""}`).catch(() => {})
        await afterDelivered(d, req.staff.name)
        return res.status(200).json({ delivery: deskOut(d) })
    } catch (error) { return fail(res, "Reparto entrega en local", error) }
})

// PIN bloqueado (5 fallos): el encargado autoriza la entrega con su clave y un motivo
const authorizeSchema = z.strictObject({ pin: pinSchema, note: text(200, 3) })
driverRouter.post("/device/delivery/:id/authorize", ...desk, validId, async (req, res) => {
    const parsed = authorizeSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        if (!(await staffPin(req, res, parsed.data.pin, MANAGER_ROLES))) return
        const now = new Date()
        const cur = await Delivery.findOne(deskFind(req, { status: { $in: ["on_route", "pickup"] }, "pin.locked": true })).select("status driver").lean()
        if (!cur) return res.status(409).json({ code: "DELIVERY_CHANGED" })
        const d = await Delivery.findOneAndUpdate(
            deskFind(req, { status: cur.status, "pin.locked": true }),
            { $set: { status: "delivered", "times.deliveredAt": now, driverPoint: null, outcome: { place: cur.status === "pickup" ? "local" : "hand", receiverName: "", note: parsed.data.note, by: cur.driver || staffWho(req), authorizedBy: staffWho(req), at: now, point: null } } },
            { returnDocument: "after" }
        ).lean()
        if (!d) return res.status(409).json({ code: "DELIVERY_CHANGED" })
        await addEvent(d._id, "authorized", `${req.staff.name} · ${parsed.data.note}`)
        await audit(req, "delivery", "ok", `entrega sin PIN autorizada · #${d.code} · ${parsed.data.note}`).catch(() => {})
        await afterDelivered(d, req.staff.name)
        return res.status(200).json({ delivery: deskOut(d) })
    } catch (error) { return fail(res, "Reparto autorizar", error) }
})

// Cerrar sin entregar (el cobro se devuelve, si corresponde, desde Cobros como siempre)
driverRouter.post("/device/delivery/:id/fail", ...desk, validId, async (req, res) => {
    const parsed = authorizeSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        if (!(await staffPin(req, res, parsed.data.pin, MANAGER_ROLES))) return
        const now = new Date()
        const d = await Delivery.findOneAndUpdate(
            deskFind(req, { status: { $in: ["absent", "returned", "pickup", "waiting"] } }),
            { $set: { status: "failed", driverPoint: null, "outcome.note": parsed.data.note, "outcome.at": now, "outcome.by": staffWho(req) }, $push: { events: { type: "failed", at: now, note: `${req.staff.name} · ${parsed.data.note}` } } },
            { returnDocument: "after" }
        ).lean()
        if (!d) return res.status(409).json({ code: "DELIVERY_CHANGED" })
        await online.completeOrder({ _id: d.orderId, tenantId: d.tenantId }, `${req.staff.name} (no entregado)`)
        await audit(req, "delivery", "ok", `no entregado · #${d.code} · ${parsed.data.note}`).catch(() => {})
        return res.status(200).json({ delivery: deskOut(d) })
    } catch (error) { return fail(res, "Reparto no entregado", error) }
})

// Incidencias y emergencias vistas
driverRouter.post("/device/delivery/:id/seen", ...desk, validId, async (req, res) => {
    try {
        await Delivery.updateOne(deskFind(req), { $set: { "incidents.$[i].seen": true } }, { arrayFilters: [{ "i.seen": false }] })
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Reparto visto", error) }
})
driverRouter.post("/device/delivery/drivers/:id/emergency-seen", ...desk, validId, async (req, res) => {
    try {
        await DriverState.updateOne({ ...sc(req), employeeId: req.params.id }, { $set: { "emergency.seen": true } })
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Reparto emergencia vista", error) }
})

// Registro del reparto de un pedido (historial de Cobros: quién, cuándo, dónde y fotos)
driverRouter.get("/device/delivery/by-order/:id", ...desk, validId, async (req, res) => {
    try {
        const d = await Delivery.findOne({ orderId: req.params.id, ...sc(req) }).lean()
        if (!d) return res.status(404).json({ code: "NOT_FOUND" })
        res.set("Cache-Control", "no-store")
        return res.status(200).json({ delivery: deskOut(d), code: d.code })
    } catch (error) { return fail(res, "Reparto registro", error) }
})

// Foto (entrega, puerta o incidencia) para la caja: la URL de Cloudinary nunca sale del servidor
const photoQuery = z.strictObject({ kind: z.enum(PHOTO_KINDS), incident: z.string().regex(OBJECT_ID).optional() })
driverRouter.get("/device/delivery/:id/photo", ...desk, validId, async (req, res) => {
    const parsed = photoQuery.safeParse(req.query)
    if (!parsed.success) return bad(res)
    try {
        const d = await Delivery.findOne(deskFind(req)).select(PHOTO_FIELDS).lean()
        if (!d) return res.status(404).json({ code: "NOT_FOUND" })
        return sendPhoto(res, pickPhoto(d, parsed.data.kind, parsed.data.incident))
    } catch (error) { return fail(res, "Reparto foto", error) }
})
async function sendPhoto(res, p) {
    if (!p?.publicId || p.deletedAt || new Date(p.expiresAt) < new Date()) return res.status(404).json({ code: "PHOTO_GONE" })
    const buf = await cloudinary.readPrivate(p.publicId, p.format || "jpg")
    res.set("Cache-Control", "no-store")
    return res.status(200).json({ dataUrl: `data:image/${p.format === "png" ? "png" : p.format === "webp" ? "webp" : "jpeg"};base64,${buf.toString("base64")}`, expiresAt: p.expiresAt })
}

// Cliente: la foto de su entrega (con el token del link de su pedido)
driverRouter.post("/online/orders/:orderId/delivery-photo", byKey(20, 10 * 60_000, clientKey), async (req, res) => {
    const parsed = z.strictObject({ token: z.string().min(20).max(100), kind: z.enum(PHOTO_KINDS).optional().default("delivery"), incident: z.string().regex(OBJECT_ID).optional() }).safeParse(req.body)
    if (!OBJECT_ID.test(req.params.orderId || "") || !parsed.success || !online.tokenOk(req.params.orderId, parsed.data.token)) return res.status(404).json({ code: "NOT_FOUND" })
    try {
        // Cualquier foto de SU reparto (entrega, visita o incidencia): el token solo abre su pedido
        const d = await Delivery.findOne({ orderId: req.params.orderId }).select(PHOTO_FIELDS).lean()
        return sendPhoto(res, d ? pickPhoto(d, parsed.data.kind, parsed.data.incident) : null)
    } catch (error) { return fail(res, "Reparto foto cliente", error) }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Dueño: ajustes del reparto
// ═════════════════════════════════════════════════════════════════════════════
const ownerModule = async (req, res, next) => {
    try {
        const t = await Tenant.findOne({ _id: req.tenant.tenantId }).select("modules").lean()
        return moduleOn(t) ? next() : res.status(409).json({ code: "MODULE_REQUIRED", module: "delivery" })
    } catch (error) { return fail(res, "Reparto módulo", error) }
}
driverRouter.get("/admin/delivery/settings", ...ownerGuards, ownerModule, async (req, res) => {
    try {
        const tenantId = req.tenant.tenantId
        const [s, branches] = await Promise.all([loadDeliverySettings(tenantId), Branch.find({ tenantId, status: "active" }).select("name").sort({ createdAt: 1 }).limit(40).lean()])
        return res.status(200).json({ ...s, phones: branches.map((b) => ({ branchId: String(b._id), name: b.name, phone: phoneFor(s, b._id) })) })
    } catch (error) { return fail(res, "Reparto ajustes", error) }
})
const PHONE = /^\+?[0-9 ()-]{6,30}$/
const settingsSchema = z.strictObject({
    maxActive: z.number().int().min(1).max(12),
    acceptRadiusM: z.number().int().min(0).max(2000),
    features: z.strictObject({ checklist: z.boolean(), route: z.boolean(), nearNotice: z.boolean(), emergency: z.boolean(), tracking: z.boolean(), liveMap: z.boolean() }),
    phones: z.array(z.strictObject({ branchId: z.string().regex(OBJECT_ID), phone: z.string().trim().max(30).refine((v) => v === "" || PHONE.test(v)) })).max(40),
})
driverRouter.put("/admin/delivery/settings", ...ownerGuards, ownerModule, ownerSign("delivery"), async (req, res) => {
    const parsed = settingsSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const tenantId = req.tenant.tenantId
        const ids = [...new Set(parsed.data.phones.map((p) => p.branchId))]
        if (ids.length !== parsed.data.phones.length) return bad(res)
        if (ids.length && (await Branch.countDocuments({ _id: { $in: ids.map(oid) }, tenantId })) !== ids.length) return res.status(400).json({ code: "INVALID_BRANCHES" })
        await DeliverySettings.updateOne(
            { tenantId },
            { $set: { maxActive: parsed.data.maxActive, acceptRadiusM: parsed.data.acceptRadiusM, features: parsed.data.features, phones: parsed.data.phones.map((p) => ({ branchId: oid(p.branchId), phone: p.phone })), updatedAt: new Date() }, $setOnInsert: { tenantId } },
            { upsert: true, runValidators: true }
        )
        await audit(req, "delivery", "ok", `reparto: máx ${parsed.data.maxActive} · radio ${parsed.data.acceptRadiusM} m · ${Object.entries(parsed.data.features).filter(([, v]) => v).map(([k]) => k).join(",") || "sin extras"}`)
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Reparto ajustes guardar", error) }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Repartidores sin conexión → "fuera"
// ═════════════════════════════════════════════════════════════════════════════
// Si cerró sesión sin tocar "Fuera", se le venció la sesión o cerró la pantalla, deja de
// latir. A los 3 min pasa a "fuera" y no se le puede asignar. Al volver, toca "Disponible".
// Con pedidos en la mano no se lo saca (sigue siendo su responsabilidad): la caja lo ve "sin señal".
const STALE_MS = 3 * 60_000
async function staleDrivers(scope = {}) {
    const now = new Date()
    const busy = await Delivery.distinct("driver.id", { ...scope, status: { $in: ["assigned", "accepted", "on_route", "absent"] } })
    const r = await DriverState.updateMany(
        { ...scope, status: { $in: ["available", "paused"] }, $or: [{ lastSeenAt: { $lt: new Date(now - STALE_MS) } }, { lastSeenAt: null }], employeeId: { $nin: busy.filter(Boolean) } },
        { $set: { status: "off", since: now, point: null } }
    )
    if (r.modifiedCount) console.info(`Reparto · ${r.modifiedCount} repartidores sin conexión pasaron a "fuera"`)
    return r.modifiedCount
}
if (process.env.NODE_ENV !== "test") {
    const t = setInterval(() => staleDrivers().catch((e) => console.error("Reparto · sin conexión 🔴", e?.message)), 60_000)
    t.unref?.()
}

// ═════════════════════════════════════════════════════════════════════════════
//  Mails y limpieza
// ═════════════════════════════════════════════════════════════════════════════
async function mailOrder(d, kind, extra) {
    try {
        const o = await OnlineOrder.findOne({ _id: d.orderId, tenantId: d.tenantId }).lean()
        if (o) await online.mailFor(o, kind, extra)
    } catch (e) { console.error("Reparto · mail 🔴", e?.message) }
}

// Fotos con más de 15 días: se borran de Cloudinary (y se marcan); si falla, se reintenta en la próxima vuelta
async function purgePhotos(now = new Date()) {
    if (!cloudinary.enabled()) return 0
    let n = 0
    const old = { "photo.expiresAt": { $lt: now }, "photo.deletedAt": null }
    const list = await Delivery.find({ $or: [
        { "photo.expiresAt": { $lt: now }, "photo.deletedAt": null },
        { "absent.photo.expiresAt": { $lt: now }, "absent.photo.deletedAt": null },
        { incidents: { $elemMatch: old } }, { visits: { $elemMatch: old } }, { evidence: { $elemMatch: old } },
    ] }).select(PHOTO_FIELDS).limit(100).lean()
    const due = (p) => p?.publicId && !p.deletedAt && new Date(p.expiresAt) < now
    for (const d of list) {
        // [ruta simple | [lista, id], publicId]
        const jobs = []
        if (due(d.photo)) jobs.push(["photo", d.photo.publicId])
        if (due(d.absent?.photo)) jobs.push(["absent.photo", d.absent.photo.publicId])
        for (const list of ["incidents", "visits", "evidence"]) for (const x of d[list] || []) if (due(x.photo)) jobs.push([[list, x._id], x.photo.publicId])
        for (const [path, publicId] of jobs) {
            try {
                await cloudinary.destroyPrivate(publicId)
                if (Array.isArray(path)) await Delivery.updateOne({ _id: d._id }, { $set: { [`${path[0]}.$[x].photo.deletedAt`]: now } }, { arrayFilters: [{ "x._id": path[1] }] })
                else await Delivery.updateOne({ _id: d._id }, { $set: { [`${path}.deletedAt`]: now } })
                n++
            } catch (error) { console.error("Reparto · borrar foto 🔴", error?.message) }
        }
    }
    if (n) console.info(`Reparto · ${n} fotos de más de ${PHOTO_DAYS} días borradas de Cloudinary`)
    return n
}
if (process.env.NODE_ENV !== "test") {
    const t = setInterval(() => purgePhotos().catch((e) => console.error("Reparto · limpieza 🔴", e?.message)), 30 * 60_000)
    t.unref?.()
}

module.exports = driverRouter
module.exports.hooks = { onAccepted, publicFor, deskFor, hasActive, attentionCount, moduleOn }
module.exports.internals = { encryptPin, decryptPin, samePin, purgePhotos, loadDeliverySettings, staleDrivers }