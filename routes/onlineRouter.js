// ─────────────────────────────────────────────────────────────────────────────
// Pedidos online: carta pública, presupuesto, estado del pedido, historial del
// cliente, la bandeja de caja (aceptar / rechazar / listo / entregado) y la
// configuración del dueño. El cobro (Stripe con captura manual) vive en
// stripeRouterOnline.js y los mails en contactRouterOnline.js.
//
// Archivo propio: sin el módulo "pedidos_online" todo responde 404 y una
// instalación que no lo vende ni lo monta (ver index.js).
//
// Reglas que no se negocian:
//   - Precios, opciones, disponibilidad, horario y descuentos los calcula el
//     servidor desde la base. Del navegador solo llegan ids, cantidades y claves.
//   - El estado de un pedido se ve con su id + token (HMAC del servidor). Sin
//     token, o con el de otro pedido: 404 (no confirma que exista).
//   - Los cambios de estado son atómicos (pending → accepting → accepted): dos
//     equipos tocando a la vez no cobran dos veces ni aceptan uno rechazado.
//   - Si nadie responde a tiempo, el pedido se rechaza solo y la tarjeta se libera.
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const crypto = require("crypto")
const mongoose = require("mongoose")
const { z } = require("zod")
const { rateLimit } = require("express-rate-limit")
const onlineRouter = express.Router()

const Tenant = require("../models/TenantSchema")
const Branch = require("../models/BranchSchema")
const Customer = require("../models/CustomerSchema")
const Coupon = require("../models/CouponSchema")
const LoyaltyLedger = require("../models/LoyaltyLedgerSchema")
const Order = require("../models/OrderSchema")
const Payment = require("../models/PaymentSchema")
const Sale = require("../models/SaleSchema")
const MenuSet = require("../models/MenuSetSchema")
const { MenuCategory, MenuItem, LANGUAGES } = require("../models/MenuItemSchema")
const { OnlineOrder, OnlineSettings, REJECT_REASONS, LIMITS } = require("../models/OnlineOrderSchema")
const { serverCurrency } = Tenant
const verifyToken = require("../middleware/authMiddleware")
const { clientKey } = require("../middleware/rateLimitMiddleware")
const { ownerGuards, ownerSign } = require("../middleware/ownerGuard")
const { audit } = require("../middleware/requireSignature")
const { deviceAuth, requireStaff, deviceLimiter, checkEmployeePin } = require("./deviceRouter")
const { loadPrintCtx, printTargetsFor } = require("../utils/printRouting")
const cloudinary = require("../utils/cloudinary")
const mails = require("./contactRouterOnline")
// Reparto (módulo "delivery", archivo propio): si no está, los envíos se cierran desde caja como antes
const deliveryHooks = () => { try { return require("./driverRouter").hooks } catch { return null } }

const MODULE = "pedidos_online"
const DESK_ROLES = ["caja", "encargado", "admin"]
const OBJECT_ID = /^[a-f0-9]{24}$/i
const KEY = /^[a-z0-9-]{1,24}$/
const INSTANCE = /^[a-z0-9-]{6,36}$/i
const MAX_ONLINE_CENTS = 200_000          // tope por pedido (frena pruebas de tarjetas robadas con montos grandes)
const ACTIVE = ["pending", "accepting", "accepted", "ready"]
const PAID = ["accepted", "ready", "completed"]
const LOCK_MS = 60_000
const ORDER_KEEP_MS = 30 * 24 * 60 * 60 * 1000 // comanda de cocina: como las de mesa

// ─── Ayudas ───────────────────────────────────────────────────────────────────
const bad = (res) => res.status(400).json({ code: "VALIDATION_ERROR" })
const fail = (res, label, error) => {
    console.error(`${label} 🔴`, error?.message)
    if (!res.headersSent) res.status(500).json({ code: "INTERNAL_ERROR" })
}
const noCtrl = (v) => !/[\u0000-\u001F\u007F]/.test(v)
const text = (max, min = 0) => z.string().trim().min(min).max(max).refine(noCtrl)
const objectId = z.string().regex(OBJECT_ID)

// ─── Zona de envío (sin APIs externas) ────────────────────────────────────────
// La ubicación la da el navegador del cliente (permiso de geolocalización) y la
// distancia en línea recta se calcula acá con la fórmula de haversine. Es un dato
// del cliente: se puede falsear, así que solo FILTRA (el pago se cobra recién
// cuando la caja acepta, y la caja ve la distancia, el mapa y la dirección).
const locationSchema = z.strictObject({
    lat: z.number().finite().min(-90).max(90),
    lng: z.number().finite().min(-180).max(180),
    accuracy: z.number().finite().min(0).max(100_000),
})
const MAX_ACCURACY_M = 2000 // peor que esto no sirve para decidir (ubicación por IP o wifi)
function haversineKm(a, b) {
    const R = 6371.0088, rad = (d) => (d * Math.PI) / 180
    const dLat = rad(b.lat - a.lat), dLng = rad(b.lng - a.lng)
    const h = Math.sin(dLat / 2) ** 2 + Math.cos(rad(a.lat)) * Math.cos(rad(b.lat)) * Math.sin(dLng / 2) ** 2
    return 2 * R * Math.asin(Math.min(1, Math.sqrt(h)))
}
const round = (n, d) => Math.round(n * 10 ** d) / 10 ** d
// ¿Puede pedir envío desde ahí? null = el local no tiene zona configurada
function deliveryCheck(cfg, location) {
    if (!(cfg.deliveryRadiusKm > 0) || !cfg.origin) return null
    const out = { radiusKm: cfg.deliveryRadiusKm, allowUnverified: !!cfg.allowUnverified, distanceKm: null, verified: false, allowed: false, reason: null, geo: null }
    if (!location) return { ...out, allowed: out.allowUnverified, reason: "LOCATION_REQUIRED" }
    const distanceKm = round(haversineKm(cfg.origin, location), 2)
    const geo = { lat: round(location.lat, 5), lng: round(location.lng, 5), accuracyM: Math.round(location.accuracy), distanceKm, verified: false }
    // Fuera de la zona: no se deja pedir aunque el dueño permita pedidos sin ubicación
    if (distanceKm > cfg.deliveryRadiusKm) return { ...out, distanceKm: round(distanceKm, 1), reason: "OUT_OF_RANGE", geo }
    if (location.accuracy > MAX_ACCURACY_M) return { ...out, distanceKm: round(distanceKm, 1), allowed: out.allowUnverified, reason: "LOCATION_INACCURATE", geo }
    return { ...out, distanceKm: round(distanceKm, 1), verified: true, allowed: true, geo: { ...geo, verified: true } }
}
const deliveryOut = (c) => (c ? { radiusKm: c.radiusKm, allowUnverified: c.allowUnverified, distanceKm: c.distanceKm, verified: c.verified, allowed: c.allowed, reason: c.reason } : null)
const cleanNote = (s) => String(s || "").replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, 200)
const firstName = (names, langs) => [...langs, ...LANGUAGES].map((l) => names?.[l]).find(Boolean) || "—"
const oid = (v) => new mongoose.Types.ObjectId(String(v))
const byIp = (limit, windowMs) => rateLimit({ windowMs, limit, standardHeaders: "draft-8", legacyHeaders: false, keyGenerator: clientKey, message: { code: "TOO_MANY_REQUESTS" } })
const readLimiter = byIp(240, 60_000)
const quoteLimiter = byIp(60, 60_000)
const statusLimiter = byIp(60, 60_000)

const addEvent = (orderId, type, note = "") =>
    OnlineOrder.updateOne({ _id: orderId }, { $push: { events: { $each: [{ type, at: new Date(), note: cleanNote(note) }], $slice: -LIMITS.events } } })

// ─── Token de estado: HMAC(id) con una clave derivada del pepper del servidor ─
// No se guarda en la base: si alguien lee la base, no puede armar links de estado.
function statusKey() {
    const pepper = String(process.env.ADMIN_SIGN_PEPPER || "")
    if (pepper.length < 16) return null
    return crypto.createHmac("sha256", pepper).update("online-order-status-v1").digest()
}
const statusToken = (orderId) => {
    const key = statusKey()
    return key ? crypto.createHmac("sha256", key).update(String(orderId)).digest("base64url") : null
}
function tokenOk(orderId, token) {
    const expected = statusToken(orderId)
    if (!expected || typeof token !== "string" || token.length !== expected.length) return false
    return crypto.timingSafeEqual(Buffer.from(token), Buffer.from(expected))
}
const frontUrl = () => String(process.env.FRONT_END || "").trim().replace(/^(["'])(.*)\1$/, "$2").replace(/\/+$/, "")
// El token va en el fragmento (#): el navegador no lo manda a ningún servidor ni queda en logs
const statusLink = (orderId) => `${frontUrl()}/onlineOrders/estado#o=${orderId}&t=${statusToken(orderId)}`

// ─── Restaurante, módulo y configuración ──────────────────────────────────────
let tenantCache = { at: 0, value: null }
async function loadTenant() {
    if (tenantCache.value && Date.now() - tenantCache.at < 15_000) return tenantCache.value
    const t = await Tenant.findOne({ status: "active" }).select("_id name modules loyalty").lean()
    tenantCache = { at: Date.now(), value: t }
    return t
}
const onlineOn = (t) => !!t && (t.modules || []).includes(MODULE)
const clubOn = (t) => !!t && (t.modules || []).includes("fidelizacion")

async function loadSettings(tenantId) {
    const s = await OnlineSettings.findOne({ tenantId }).lean()
    return { setsEnabled: !!s?.setsEnabled, branches: (s?.branches || []).map((b) => ({ ...b, branchId: String(b.branchId) })), updatedAt: s?.updatedAt || null }
}
const branchCfg = (settings, branchId) => {
    const b = settings.branches.find((x) => x.branchId === String(branchId)) || {}
    return {
        acceptTimeoutMin: b.acceptTimeoutMin ?? 10, deliveryFeeCents: b.deliveryFeeCents ?? 0,
        minOrderCents: b.minOrderCents ?? 0, defaultReadyMin: b.defaultReadyMin ?? 20,
        origin: b.origin && Number.isFinite(b.origin.lat) && Number.isFinite(b.origin.lng) ? { lat: b.origin.lat, lng: b.origin.lng } : null,
        deliveryRadiusKm: b.deliveryRadiusKm ?? 0, allowUnverified: !!b.allowUnverified,
    }
}

// Público: si el restaurante no tiene el módulo, la página no existe (404)
async function needsOnline(req, res, next) {
    try {
        const t = await loadTenant()
        if (!onlineOn(t)) return res.status(404).json({ code: "ONLINE_UNAVAILABLE" })
        if (!statusKey()) { console.error("ADMIN_SIGN_PEPPER sin configurar: pedidos online apagados 🔴"); return res.status(503).json({ code: "ONLINE_UNAVAILABLE" }) }
        req.tenantDoc = t
        next()
    } catch (error) { return fail(res, "Online tenant", error) }
}

// Cliente con sesión (opcional): si la cookie es válida y es "cliente" queda en req.user;
// si no hay sesión o no sirve, sigue como invitado (nunca falla por esto).
function optionalCustomer(req, res, next) {
    if (!req.cookies?.idToken && !req.headers.authorization) return next()
    let done = false
    const guest = () => { if (done) return; done = true; req.user = null; next() }
    const fakeRes = { status: () => ({ json: guest }) }
    verifyToken(req, fakeRes, () => {
        if (done) return
        done = true
        if (req.role !== "cliente") req.user = null
        next()
    }).catch(guest)
}

// ─── Horario de pedidos del local (en la hora del LOCAL) ─────────────────────
function localNow(tz, at = new Date()) {
    const p = Object.fromEntries(new Intl.DateTimeFormat("en-GB", { timeZone: tz || "UTC", year: "numeric", month: "2-digit", day: "2-digit", weekday: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" })
        .formatToParts(at).map((x) => [x.type, x.value]))
    return { ymd: `${p.year}-${p.month}-${p.day}`, wd: { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 }[p.weekday], min: Number(p.hour) * 60 + Number(p.minute) }
}
const toMin = (hhmm) => Number(hhmm.slice(0, 2)) * 60 + Number(hhmm.slice(3, 5))
const addDays = (ymd, n) => new Date(Date.parse(`${ymd}T00:00:00Z`) + n * 864e5).toISOString().slice(0, 10)
const weekdayOf = (ymd) => new Date(`${ymd}T00:00:00Z`).getUTCDay()
const hhmm = (m) => `${String(Math.floor(m / 60) % 24).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`
// Ventanas de un día para un canal: el día especial manda sobre las franjas de la semana
function windowsOf(ordering, channel, ymd) {
    const sp = (ordering.specialDays || []).find((d) => d.date === ymd)
    if (sp) return sp.closed || !sp.open || !sp.close ? [] : [{ open: sp.open, close: sp.close }]
    const wd = weekdayOf(ymd)
    return (ordering.slots || []).filter((s) => s.channel === channel && s.day === wd).map((s) => ({ open: s.open, close: s.close }))
}
const CH = { retiro: "pickup", delivery: "delivery" }
function orderingState(branch, channel, at = new Date()) {
    const o = branch.ordering || {}
    if (!o.enabled) return { open: false, reason: "disabled" }
    if (o.pausedUntil && new Date(o.pausedUntil) > at) return { open: false, reason: "paused", until: o.pausedUntil, note: o.pauseReason || "" }
    const ch = CH[channel]
    const { ymd, min } = localNow(branch.timezone, at)
    const last = o.lastOrderMinutes ?? 30
    // Hoy y lo que viene de ayer cruzando la medianoche (20:00–01:00)
    for (const w of windowsOf(o, ch, ymd)) {
        const a = toMin(w.open), c0 = toMin(w.close), c = c0 <= a ? c0 + 1440 : c0
        if (min >= a && min < c - last) return { open: true, until: w.close, lastOrderAt: hhmm(c - last) }
    }
    for (const w of windowsOf(o, ch, addDays(ymd, -1))) {
        const a = toMin(w.open), c = toMin(w.close)
        if (c <= a && min < c - last) return { open: true, until: w.close, lastOrderAt: hhmm(c - last) }
    }
    // Próxima apertura (hasta 7 días)
    for (let d = 0; d <= 7; d++) {
        const day = addDays(ymd, d)
        const starts = windowsOf(o, ch, day).map((w) => toMin(w.open)).filter((m) => d > 0 || m > min).sort((x, y) => x - y)
        if (starts.length) return { open: false, reason: "closed", next: { date: day, time: hhmm(starts[0]), today: d === 0, tomorrow: d === 1 } }
    }
    return { open: false, reason: "closed", next: null }
}
// Tope de pedidos cada 15 minutos (lo pone el dueño en el local)
async function overCapacity(branch) {
    const max = branch.ordering?.maxOrdersPer15Min
    if (!max) return false
    const n = await OnlineOrder.countDocuments({ tenantId: branch.tenantId, branchId: branch._id, status: { $in: [...ACTIVE, "completed"] }, createdAt: { $gt: new Date(Date.now() - 15 * 60_000) } })
    return n >= max
}

// ¿El menú con precio cerrado se ofrece ahora? (días y horario del local)
function setAvailableNow(set, timezone) {
    const { wd, min } = localNow(timezone)
    const now = hhmm(min)
    if (!(set.days || []).includes(wd)) {
        return !!(set.from && set.to && set.to <= set.from && (set.days || []).includes((wd + 6) % 7) && now < set.to)
    }
    if (!set.from || !set.to) return true
    return set.from < set.to ? now >= set.from && now < set.to : now >= set.from || now < set.to
}

async function loadBranch(tenantId, branchId) {
    if (!OBJECT_ID.test(String(branchId || ""))) return null
    return Branch.findOne({ _id: branchId, tenantId, status: "active" })
        .select("tenantId name address timezone languages defaultLanguage ordering location").lean()
}
const langsOf = (branch) => [branch?.defaultLanguage, ...(branch?.languages || [])].filter((l, i, a) => l && a.indexOf(l) === i)

// ─── Carta del local (lo que se puede pedir AHORA) ────────────────────────────
async function menuFor(tenant, branch, settings) {
    const tenantId = tenant._id
    const [cats, items, sets] = await Promise.all([
        MenuCategory.find({ tenantId, active: true }).sort({ position: 1, createdAt: 1 }).limit(60).lean(),
        MenuItem.find({ tenantId, active: true, $or: [{ branchIds: { $size: 0 } }, { branchIds: branch._id }] }).sort({ position: 1, createdAt: 1 }).limit(500).lean(),
        settings.setsEnabled ? MenuSet.find({ tenantId, active: true, $or: [{ branchIds: { $size: 0 } }, { branchIds: branch._id }] }).sort({ position: 1 }).limit(30).lean() : [],
    ])
    const catIds = new Set(cats.map((c) => String(c._id)))
    const visible = items.filter((i) => catIds.has(String(i.categoryId)))
    const soldOut = (i) => (i.soldOutIn || []).some((b) => String(b) === String(branch._id))
    return { cats, items: visible, itemsById: new Map(visible.map((i) => [String(i._id), { ...i, soldOutHere: soldOut(i) }])), sets: sets.filter((s) => setAvailableNow(s, branch.timezone)) }
}

// ─── Precio del carrito (servidor) ────────────────────────────────────────────
// Devuelve las líneas calculadas y, si algo no se puede pedir, la lista de
// problemas por línea (para que la pantalla diga cuál y deje sacarlo).
const cartLineSchema = z.strictObject({
    itemId: objectId,
    qty: z.number().int().min(1).max(LIMITS.qty),
    options: z.array(z.strictObject({ groupKey: z.string().regex(KEY), optionKeys: z.array(z.string().regex(KEY)).max(20) })).max(LIMITS.options).default([]),
    note: text(LIMITS.note).optional().default(""),
    set: z.strictObject({ setId: objectId, instanceKey: z.string().regex(INSTANCE), stepKey: z.string().regex(KEY) }).nullable().optional(),
})
const cartSchema = z.array(cartLineSchema).min(1).max(LIMITS.cartLines)

function priceCart(cart, menu, langs) {
    const problems = []
    const lines = []
    let subtotal = 0
    const setsById = new Map(menu.sets.map((s) => [String(s._id), s]))
    // Menús: cada instancia con sus pasos entre mínimo y máximo, y solo con sus platos
    const instances = new Map()
    cart.forEach((l, index) => {
        if (!l.set) return
        const set = setsById.get(l.set.setId)
        const inst = instances.get(l.set.instanceKey) || { set, setId: l.set.setId, indexes: [] }
        if (inst.setId !== l.set.setId || l.qty !== 1) inst.bad = true
        inst.indexes.push(index)
        instances.set(l.set.instanceKey, inst)
    })
    if (instances.size > 10) return { error: "INVALID_SET" }
    const badInstances = new Set()
    for (const [key, inst] of instances) {
        const ls = inst.indexes.map((i) => cart[i])
        let ok = !!inst.set && !inst.bad
        if (ok) for (const step of inst.set.steps) {
            const chosen = ls.filter((x) => x.set.stepKey === step.key)
            if (chosen.length < step.min || chosen.length > step.max || chosen.some((x) => !step.itemIds.some((id) => String(id) === x.itemId))) ok = false
        }
        if (ok && ls.some((x) => !inst.set.steps.some((st) => st.key === x.set.stepKey))) ok = false
        if (!ok) {
            badInstances.add(key)
            problems.push({ index: inst.indexes[0], indexes: inst.indexes, code: inst.set ? "INVALID_SET" : "SET_UNAVAILABLE", name: inst.set ? firstName(inst.set.names, langs) : "" })
        }
    }
    const headerDone = new Set()
    cart.forEach((l, index) => {
        if (l.set && badInstances.has(l.set.instanceKey)) return
        if (l.set && !headerDone.has(l.set.instanceKey)) {
            headerDone.add(l.set.instanceKey)
            const set = instances.get(l.set.instanceKey).set
            subtotal += set.priceCents
            lines.push({
                itemId: set._id, name: firstName(set.names, langs), qty: 1, unitCents: set.priceCents, options: [], note: "",
                course: "menu", station: "", kind: "set", setRef: { instanceKey: l.set.instanceKey, setId: set._id, setName: firstName(set.names, langs) },
            })
        }
        const item = menu.itemsById.get(l.itemId)
        if (!item) return problems.push({ index, code: "ITEM_UNAVAILABLE", itemId: l.itemId, name: "" })
        if (item.soldOutHere) return problems.push({ index, code: "ITEM_SOLD_OUT", itemId: l.itemId, name: firstName(item.names, langs) })
        const chosen = new Map()
        for (const o of l.options || []) {
            if (chosen.has(o.groupKey)) return problems.push({ index, code: "INVALID_OPTIONS", itemId: l.itemId, name: firstName(item.names, langs) })
            chosen.set(o.groupKey, [...new Set(o.optionKeys)])
        }
        const groups = item.modifierGroups || []
        if ([...chosen.keys()].some((k) => !groups.some((g) => g.key === k))) return problems.push({ index, code: "INVALID_OPTIONS", itemId: l.itemId, name: firstName(item.names, langs) })
        const set = l.set ? instances.get(l.set.instanceKey).set : null
        let unit = set ? 0 : item.priceCents
        const options = []
        for (const g of groups) {
            const keys = chosen.get(g.key) || []
            if (keys.length < g.min || keys.length > g.max) return problems.push({ index, code: "INVALID_OPTIONS", itemId: l.itemId, name: firstName(item.names, langs) })
            for (const k of keys) {
                const opt = g.options.find((x) => x.key === k)
                if (!opt) return problems.push({ index, code: "INVALID_OPTIONS", itemId: l.itemId, name: firstName(item.names, langs) })
                unit += opt.priceDeltaCents || 0
                options.push({ groupKey: g.key, optionKey: k, name: firstName(opt.names, langs), deltaCents: opt.priceDeltaCents || 0 })
            }
        }
        unit = Math.max(0, unit)
        subtotal += unit * l.qty
        const step = set ? set.steps.find((st) => st.key === l.set.stepKey) : null
        lines.push({
            itemId: item._id, name: firstName(item.names, langs), qty: l.qty, unitCents: unit, options, note: l.note || "",
            course: item.course, station: item.station, kind: "item",
            setRef: set ? { instanceKey: l.set.instanceKey, setId: set._id, setName: firstName(set.names, langs), stepKey: step.key, stepName: firstName(step.names, langs) } : null,
        })
    })
    return { lines, subtotal, problems }
}

// ─── Club en el checkout (solo socios con sesión) ─────────────────────────────
// Puntos: mismo cálculo que en sala. Cupones: los del socio que valen online.
function pointsQuote(customerPoints, gross, cfg) {
    if (!cfg?.enabled || customerPoints < cfg.minRedeemPoints) return { amount: 0, points: 0 }
    let amount = Math.min(Math.floor((customerPoints * cfg.pointValueMilli) / 10), Math.floor((gross * cfg.maxDiscountPercent) / 100), gross)
    if (cfg.maxDiscountCents) amount = Math.min(amount, cfg.maxDiscountCents)
    if (amount <= 0) return { amount: 0, points: 0 }
    return { amount, points: Math.min(Math.ceil((amount * 10) / cfg.pointValueMilli), customerPoints) }
}
function couponAmountOnline(coupon, gross, lines) {
    if (gross < (coupon.minSpendCents || 0)) return { error: "MIN_SPEND", minSpendCents: coupon.minSpendCents }
    if (coupon.type === "percent") return { amount: Math.min(Math.floor((gross * coupon.percent) / 100), coupon.capCents || Infinity) }
    if (coupon.type === "fixed") return { amount: Math.min(coupon.fixedCents || 0, gross) }
    const best = lines.filter((l) => l.kind === "item" && String(l.itemId) === String(coupon.menuItemId) && l.unitCents > 0).sort((a, b) => b.unitCents - a.unitCents)[0]
    return best ? { amount: Math.min(best.unitCents, gross) } : { error: "ITEM_NOT_IN_ORDER", itemName: coupon.itemName || "" }
}
const couponLabel = (c) => (c.type === "item" ? `${c.itemName || "Producto"} de regalo` : c.type === "percent" ? `${c.percent}% de descuento${c.capCents ? " (con tope)" : ""}` : "Descuento fijo")
async function clubFor(req, tenant, gross, lines) {
    if (!clubOn(tenant)) return null
    const s = tenant.loyalty || {}
    const summary = {
        name: (s.clubName || "").trim() || `Club ${tenant.name || ""}`.trim(),
        points: s.points?.enabled ? { earnPerUnit: s.points.earnPerUnitCenti / 100, pointValueCents: s.points.pointValueMilli / 10, minRedeemPoints: s.points.minRedeemPoints } : null,
        stamps: s.stamps?.enabled ? { target: s.stamps.target } : null,
    }
    if (!req.user?.uid) return { status: "guest", summary }
    const c = await Customer.findOne({ uid: req.user.uid, status: "active" }).select("_id points club").lean()
    if (!c?.club?.joined) return { status: "not_member", summary }
    const now = new Date()
    const coupons = await Coupon.find({
        tenantId: tenant._id, customerId: c._id, status: "active", channel: { $in: ["online", "ambos"] },
        validFrom: { $lte: now }, $or: [{ expiresAt: null }, { expiresAt: { $gt: now } }],
    }).sort({ expiresAt: 1 }).limit(20).lean()
    const pq = pointsQuote(c.points || 0, gross, s.points)
    return {
        status: "member", summary, customerId: c._id, points: c.points || 0,
        pointsDiscount: pq.amount ? { amountCents: pq.amount, points: pq.points } : null,
        coupons: coupons.map((cp) => {
            const r = couponAmountOnline(cp, gross, lines)
            return { id: String(cp._id), label: couponLabel(cp), code: cp.code, expiresAt: cp.expiresAt, amountCents: r.amount || 0, problem: r.error || null, minSpendCents: cp.minSpendCents || 0, itemName: cp.itemName || "" }
        }),
    }
}

// Devuelve el descuento reservado si el pedido no se cobró (una sola vez: discount.released)
async function releaseDiscount(order) {
    const d = order.discount
    if (!d || d.released) return
    const got = await OnlineOrder.findOneAndUpdate({ _id: order._id, "discount.released": false }, { $set: { "discount.released": true } }).select("_id").lean()
    if (!got) return
    const customerId = order.customer?.customerId
    if (d.kind === "coupon" && d.couponId) {
        await Coupon.updateOne({ _id: d.couponId, status: "reserved", "reserved.sessionId": order._id }, { $set: { status: "active", reserved: null } })
        if (customerId) await LoyaltyLedger.create({ tenantId: order.tenantId, customerId, kind: "coupon_released", couponId: d.couponId, sessionId: order._id, note: "pedido online no cobrado", key: `online-coupon-release:${order._id}` }).catch(() => {})
    } else if (d.kind === "points" && d.points > 0 && customerId) {
        await Customer.updateOne({ _id: customerId }, { $inc: { points: d.points } })
        await LoyaltyLedger.create({ tenantId: order.tenantId, customerId, kind: "points_release", delta: d.points, sessionId: order._id, note: "pedido online no cobrado", key: `online-points-release:${order._id}` }).catch(() => {})
    }
}

// ─── Salidas ──────────────────────────────────────────────────────────────────
const linesOut = (lines) => lines.map((l) => ({
    itemId: String(l.itemId), name: l.name, qty: l.qty, unitCents: l.unitCents, kind: l.kind,
    options: (l.options || []).map((o) => o.name), note: l.note || "",
    set: l.setRef ? { instanceKey: l.setRef.instanceKey, setName: l.setRef.setName, stepName: l.setRef.stepName || "" } : null,
}))
const cartOut = (cart) => (cart || []).map((c) => ({
    itemId: String(c.itemId), qty: c.qty, note: c.note || "",
    options: (c.options || []).map((o) => ({ groupKey: o.groupKey, optionKeys: o.optionKeys })),
    set: c.set ? { setId: String(c.set.setId), instanceKey: c.set.instanceKey, stepKey: c.set.stepKey } : null,
}))
const PUBLIC_STATUS = { draft: "payment", accepting: "pending", rejecting: "pending" }
// Lo que ve el cliente con su link (nada interno: ni quién del personal, ni eventos, ni ids de Stripe)
function orderPublic(o, branch) {
    const status = PUBLIC_STATUS[o.status] || o.status
    return {
        id: String(o._id), code: o.code, status, channel: o.channel, createdAt: o.createdAt, currency: o.currency,
        branch: branch ? { id: String(branch._id), name: branch.name, address: [branch.address?.street, branch.address?.city].filter(Boolean).join(", ") } : null,
        customerName: String(o.customer?.name || "").split(" ")[0],
        delivery: o.delivery ? { street: o.delivery.street, floor: o.delivery.floor, city: o.delivery.city } : null,
        lines: linesOut(o.lines), cart: cartOut(o.cart),
        subtotalCents: o.subtotalCents, deliveryFeeCents: o.deliveryFeeCents, discountCents: o.discountCents, totalCents: o.totalCents,
        discountLabel: o.discount?.label || null,
        charged: PAID.includes(o.status),
        released: ["rejected", "expired", "cancelled", "review"].includes(o.status),
        acceptBy: o.status === "pending" || o.status === "accepting" ? o.acceptBy : null,
        readyAt: o.decision?.readyAt || null,
        reason: ["rejected", "expired"].includes(o.status) ? { code: o.decision?.reasonCode || (o.status === "expired" ? "sin_respuesta" : "otro"), text: o.decision?.reason || "", unavailable: (o.decision?.unavailable || []).map((u) => ({ itemId: String(u.itemId), name: u.name })) } : null,
    }
}
// Lo que ve caja: con los datos de contacto (los necesita para llamar o entregar)
function orderDesk(o, kitchen) {
    return {
        ...orderPublic(o, null),
        status: o.status,
        customer: { name: o.customer?.name || "", phone: o.customer?.phone || "", email: o.customer?.email || "", member: !!o.customer?.clubMember },
        delivery: o.delivery ? {
            street: o.delivery.street, floor: o.delivery.floor || "", city: o.delivery.city, postalCode: o.delivery.postalCode || "", notes: o.delivery.notes || "",
            // Para la caja: distancia y punto del móvil del cliente (o que no se pudo comprobar)
            geo: o.delivery.geo ? { lat: o.delivery.geo.lat ?? null, lng: o.delivery.geo.lng ?? null, accuracyM: o.delivery.geo.accuracyM ?? null, distanceKm: o.delivery.geo.distanceKm ?? null, verified: !!o.delivery.geo.verified } : null,
        } : null,
        notes: o.notes || "",
        decision: o.decision ? { by: o.decision.by?.name || "", at: o.decision.at, readyMinutes: o.decision.readyMinutes ?? null, reasonCode: o.decision.reasonCode || null, reason: o.decision.reason || "" } : null,
        readyMarkedAt: o.readyAt, completedAt: o.completedAt,
        kitchen: kitchen || null, // { total, ready } de lo que sale por cocina y barra
        timeoutMin: o.timeoutMin,
    }
}

// ═════════════════════════════════════════════════════════════════════════════
//  Público
// ═════════════════════════════════════════════════════════════════════════════
// Locales, canales abiertos ahora y datos para el checkout
onlineRouter.get("/online/config", readLimiter, needsOnline, async (req, res) => {
    try {
        const t = req.tenantDoc
        const [branches, settings] = await Promise.all([
            Branch.find({ tenantId: t._id, status: "active", "ordering.enabled": true }).select("tenantId name address timezone languages defaultLanguage ordering").sort({ createdAt: 1 }).limit(40).lean(),
            loadSettings(t._id),
        ])
        res.set("Cache-Control", "no-store")
        return res.status(200).json({
            restaurant: t.name, currency: serverCurrency(), stripe: require("./stripeRouterOnline").stripeEnabled(),
            club: clubOn(t) ? (await clubFor({ user: null }, t, 0, []))?.summary ?? null : null,
            branches: branches.map((b) => {
                const cfg = branchCfg(settings, b._id)
                return {
                    id: String(b._id), name: b.name, address: [b.address?.street, b.address?.city].filter(Boolean).join(", "),
                    timezone: b.timezone, languages: langsOf(b),
                    retiro: orderingState(b, "retiro"), delivery: orderingState(b, "delivery"),
                    deliveryFeeCents: cfg.deliveryFeeCents, minOrderCents: cfg.minOrderCents, readyMin: cfg.defaultReadyMin,
                    // Solo el radio (las coordenadas del local no hacen falta en el navegador)
                    deliveryZone: cfg.deliveryRadiusKm > 0 && cfg.origin ? { radiusKm: cfg.deliveryRadiusKm, allowUnverified: cfg.allowUnverified } : null,
                }
            }),
        })
    } catch (error) { return fail(res, "Online config", error) }
})

// Carta de un local (solo lo que se puede pedir ahora)
onlineRouter.get("/online/menu/:branchId", readLimiter, needsOnline, async (req, res) => {
    try {
        const t = req.tenantDoc
        const branch = await loadBranch(t._id, req.params.branchId)
        if (!branch || !branch.ordering?.enabled) return res.status(404).json({ code: "NOT_FOUND" })
        const settings = await loadSettings(t._id)
        const menu = await menuFor(t, branch, settings)
        const langs = langsOf(branch)
        const used = new Set(menu.items.map((i) => String(i.categoryId)))
        const visibleIds = new Set(menu.items.map((i) => String(i._id)))
        res.set("Cache-Control", "no-store")
        return res.status(200).json({
            currency: serverCurrency(), languages: langs,
            categories: menu.cats.filter((c) => used.has(String(c._id))).map((c) => ({ id: String(c._id), names: c.names })),
            items: menu.items.map((i) => {
                const gallery = new Map((i.images || []).map((g) => [g.key, g]))
                return {
                    id: String(i._id), categoryId: String(i.categoryId), names: i.names, descriptions: i.descriptions || {},
                    priceCents: i.priceCents, course: i.course, allergens: i.allergens || [], diet: i.diet || {},
                    imageUrl: cloudinary.imageUrl(i.image, "c_fill,w_640,h_480,f_auto,q_auto"),
                    images: (i.images || []).slice(0, 5).map((g) => cloudinary.imageUrl(g, "c_fill,w_960,h_720,f_auto,q_auto")).filter(Boolean),
                    soldOut: (i.soldOutIn || []).some((b) => String(b) === String(branch._id)),
                    modifierGroups: (i.modifierGroups || []).map((g) => ({
                        key: g.key, names: g.names, min: g.min, max: g.max,
                        options: (g.options || []).map((o) => ({
                            key: o.key, names: o.names, priceDeltaCents: o.priceDeltaCents || 0,
                            imageUrl: o.imageKey && gallery.has(o.imageKey) ? cloudinary.imageUrl(gallery.get(o.imageKey), "c_fill,w_640,h_480,f_auto,q_auto") : null,
                        })),
                    })),
                }
            }),
            sets: menu.sets.map((s) => ({
                id: String(s._id), names: s.names, descriptions: s.descriptions || {}, priceCents: s.priceCents,
                steps: s.steps.map((st) => ({ key: st.key, names: st.names, min: st.min, max: st.max, itemIds: st.itemIds.map(String).filter((id) => visibleIds.has(id)) })),
            })),
        })
    } catch (error) { return fail(res, "Online menu", error) }
})

// Presupuesto: precios del servidor, envío, mínimo, horario y club (si hay sesión)
const quoteSchema = z.strictObject({ branchId: objectId, channel: z.enum(["retiro", "delivery"]), cart: cartSchema, location: locationSchema.optional() })
onlineRouter.post("/online/quote", quoteLimiter, needsOnline, optionalCustomer, async (req, res) => {
    const parsed = quoteSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const ctx = await quoteContext(req.tenantDoc, parsed.data)
        if (ctx.error) return res.status(ctx.error.status).json(ctx.error.body)
        const club = await clubFor(req, req.tenantDoc, ctx.priced.subtotal, ctx.priced.lines)
        res.set("Cache-Control", "no-store")
        return res.status(200).json({
            lines: linesOut(ctx.priced.lines), problems: ctx.priced.problems,
            subtotalCents: ctx.priced.subtotal, deliveryFeeCents: ctx.fee, totalCents: ctx.priced.subtotal + ctx.fee,
            minOrderCents: ctx.cfg.minOrderCents, ordering: ctx.state, busy: ctx.busy, maxCents: MAX_ONLINE_CENTS,
            delivery: deliveryOut(ctx.delivery),
            club: club ? { ...club, customerId: undefined } : null,
        })
    } catch (error) { return fail(res, "Online quote", error) }
})
// Zona de envío: ¿llegamos hasta ahí? (antes de armar el pedido). Mismo cálculo que el checkout.
const zoneSchema = z.strictObject({ branchId: objectId, location: locationSchema.optional() })
onlineRouter.post("/online/zone", quoteLimiter, needsOnline, async (req, res) => {
    const parsed = zoneSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const branch = await loadBranch(req.tenantDoc._id, parsed.data.branchId)
        if (!branch || !branch.ordering?.enabled) return res.status(404).json({ code: "NOT_FOUND" })
        const cfg = branchCfg(await loadSettings(req.tenantDoc._id), branch._id)
        res.set("Cache-Control", "no-store")
        return res.status(200).json({ delivery: deliveryOut(deliveryCheck(cfg, parsed.data.location || null)) })
    } catch (error) { return fail(res, "Online zone", error) }
})

// Todo lo que hace falta para cobrar (lo usan el presupuesto y el checkout)
async function quoteContext(tenant, { branchId, channel, cart, location }) {
    const branch = await loadBranch(tenant._id, branchId)
    if (!branch || !branch.ordering?.enabled) return { error: { status: 404, body: { code: "NOT_FOUND" } } }
    const settings = await loadSettings(tenant._id)
    const cfg = branchCfg(settings, branch._id)
    const menu = await menuFor(tenant, branch, settings)
    const priced = priceCart(cart, menu, langsOf(branch))
    if (priced.error) return { error: { status: 409, body: { code: priced.error } } }
    const fee = channel === "delivery" ? cfg.deliveryFeeCents : 0
    const state = orderingState(branch, channel)
    const busy = state.open ? await overCapacity(branch) : false
    const delivery = channel === "delivery" ? deliveryCheck(cfg, location || null) : null
    return { branch, settings, cfg, menu, priced, fee, state, busy, delivery }
}

// Estado del pedido (con su token). POST: el token no viaja en la URL.
const statusSchema = z.strictObject({ token: z.string().min(20).max(100) })
onlineRouter.post("/online/orders/:orderId/status", statusLimiter, needsOnline, async (req, res) => {
    const parsed = statusSchema.safeParse(req.body)
    if (!OBJECT_ID.test(req.params.orderId) || !parsed.success || !tokenOk(req.params.orderId, parsed.data.token)) return res.status(404).json({ code: "NOT_FOUND" })
    try {
        let o = await OnlineOrder.findOne({ _id: req.params.orderId, tenantId: req.tenantDoc._id }).lean()
        if (!o) return res.status(404).json({ code: "NOT_FOUND" })
        // Si el aviso de Stripe se perdió, se le pregunta (como mucho cada 5 s); y se resuelven vencidos
        if (o.status === "draft") o = (await require("./stripeRouterOnline").syncOrder(o)) || o
        if (o.status === "pending" && o.acceptBy && new Date(o.acceptBy) < new Date()) { await expireOrder(o); o = await OnlineOrder.findById(o._id).lean() }
        if (["accepting", "rejecting"].includes(o.status) && o.lockedUntil && new Date(o.lockedUntil) < new Date()) { await recoverStuck(o); o = await OnlineOrder.findById(o._id).lean() }
        const branch = await Branch.findOne({ _id: o.branchId, tenantId: o.tenantId }).select("name address").lean()
        const pub = orderPublic(o, branch)
        // Envío con repartidor: estado del reparto, PIN de entrega y a cuánto está
        if (o.channel === "delivery") pub.tracking = (await deliveryHooks()?.publicFor(o).catch((e) => { console.error("Reparto · estado 🔴", e?.message); return null })) || null
        res.set("Cache-Control", "no-store")
        return res.status(200).json({ order: pub })
    } catch (error) { return fail(res, "Online status", error) }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Cliente con cuenta: historial
// ═════════════════════════════════════════════════════════════════════════════
const customerGuards = [verifyToken, verifyToken.requireRole("cliente")]
onlineRouter.get("/online/me/orders", readLimiter, needsOnline, ...customerGuards, async (req, res) => {
    try {
        const list = await OnlineOrder.find({ tenantId: req.tenantDoc._id, "customer.uid": req.user.uid, status: { $nin: ["draft", "cancelled"] } })
            .sort({ createdAt: -1 }).limit(50).lean()
        const branches = await Branch.find({ tenantId: req.tenantDoc._id, _id: { $in: [...new Set(list.map((o) => String(o.branchId)))] } }).select("name address").lean()
        const byId = new Map(branches.map((b) => [String(b._id), b]))
        res.set("Cache-Control", "no-store")
        return res.status(200).json({ orders: list.map((o) => ({ ...orderPublic(o, byId.get(String(o.branchId))), statusLink: undefined })) })
    } catch (error) { return fail(res, "Online my orders", error) }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Caja: bandeja de pedidos online
// ═════════════════════════════════════════════════════════════════════════════
const needsOnlineDevice = (req, res, next) =>
    (req.restaurant?.modules || []).includes(MODULE) ? next() : res.status(404).json({ code: "ONLINE_UNAVAILABLE" })
const desk = [deviceLimiter, deviceAuth, requireStaff(DESK_ROLES), needsOnlineDevice]
const scope = (req) => ({ tenantId: req.device.tenantId, branchId: req.device.branchId })
const who = (req) => ({ id: oid(req.staff.id), name: req.staff.name })
const validOrder = (req, res, next) => (OBJECT_ID.test(req.params.orderId || "") ? next() : res.status(404).json({ code: "NOT_FOUND" }))
async function staffPin(req, res, pin) {
    const check = await checkEmployeePin(req.staff.id, req.device.tenantId, pin)
    if (!check.ok) { res.status(check.status).json(check.body); return false }
    return true
}
const pinSchema = z.string().regex(/^\d{4,6}$/)

// Barrido: vencidos y trabados (lo llama la bandeja, el estado y un intervalo)
const sweptAt = new Map()
async function sweep(sc, force = false) {
    const k = `${sc.tenantId}:${sc.branchId || "*"}`
    if (!force && Date.now() - (sweptAt.get(k) || 0) < 10_000) return
    sweptAt.set(k, Date.now())
    const now = new Date()
    const filter = { ...(sc.tenantId ? { tenantId: sc.tenantId } : {}), ...(sc.branchId ? { branchId: sc.branchId } : {}) }
    const overdue = await OnlineOrder.find({ ...filter, status: "pending", acceptBy: { $lt: now } }).limit(20).lean()
    for (const o of overdue) await expireOrder(o).catch((e) => console.error("Online vencer 🔴", e?.message))
    const stuck = await OnlineOrder.find({ ...filter, status: { $in: ["accepting", "rejecting"] }, lockedUntil: { $lt: now } }).limit(10).lean()
    for (const o of stuck) await recoverStuck(o).catch((e) => console.error("Online trabado 🔴", e?.message))
    // Pagos que el cliente dejó sin terminar: se cancelan a los 30 min (y vuelve el descuento)
    await require("./stripeRouterOnline").expireDrafts(filter).catch((e) => console.error("Online borradores 🔴", e?.message))
}

// Nadie respondió a tiempo: se libera la tarjeta y se avisa al cliente
async function expireOrder(o) {
    const claimed = await OnlineOrder.findOneAndUpdate(
        { _id: o._id, status: "pending", acceptBy: { $lt: new Date() } },
        { $set: { status: "rejecting", lockedUntil: new Date(Date.now() + LOCK_MS), decision: { at: new Date(), by: { id: null, name: "Sistema" }, reasonCode: "sin_respuesta", reason: "", unavailable: [] } } },
        { returnDocument: "after" }
    ).lean()
    if (!claimed) return
    await closeUnpaid(claimed, "expired", "nadie respondió a tiempo")
}

// Rechazo o vencimiento: cancelar la autorización, devolver el descuento, mail
async function closeUnpaid(order, finalStatus, note) {
    const r = await require("./stripeRouterOnline").cancelAuthorization(order)
    if (!r.ok) {
        // Stripe no respondió: queda "rejecting" y el barrido lo reintenta (la tarjeta sigue sin cobrarse)
        await OnlineOrder.updateOne({ _id: order._id, status: "rejecting" }, { $set: { lockedUntil: new Date(Date.now() + LOCK_MS) } })
        await addEvent(order._id, "cancel_retry", r.code || "stripe")
        return false
    }
    const done = await OnlineOrder.findOneAndUpdate(
        { _id: order._id, status: "rejecting" },
        { $set: { status: finalStatus, lockedUntil: null, "stripe.canceledAt": new Date() } },
        { returnDocument: "after" }
    ).lean()
    if (!done) return true
    await releaseDiscount(done)
    await addEvent(order._id, finalStatus, note)
    const sent = await OnlineOrder.findOneAndUpdate({ _id: order._id, "mailed.rejected": false }, { $set: { "mailed.rejected": true } }).select("_id").lean()
    if (sent) mailFor(done, "rejected")
    console.info(`Pedido online · ${finalStatus} · #${done.code}`)
    return true
}

// Estados de paso que quedaron colgados (se cortó el proceso en el medio)
async function recoverStuck(o) {
    const stripeOnline = require("./stripeRouterOnline")
    const pi = await stripeOnline.intentStatus(o)
    if (o.status === "accepting") {
        if (pi === "succeeded") return finalizeAccepted(o)
        if (pi === "requires_capture") {
            await OnlineOrder.updateOne({ _id: o._id, status: "accepting" }, { $set: { status: "pending", lockedUntil: null, decision: null } })
            return addEvent(o._id, "accept_retry", "la aceptación no terminó: vuelve a pendiente")
        }
        if (pi === "canceled") {
            await OnlineOrder.updateOne({ _id: o._id, status: "accepting" }, { $set: { status: "rejecting", decision: { ...(o.decision || {}), reasonCode: "pago", reason: "" } } })
            return closeUnpaid({ ...o, status: "rejecting" }, "expired", "la autorización de la tarjeta venció")
        }
        return
    }
    if (o.status === "rejecting") return closeUnpaid(o, o.decision?.reasonCode === "sin_respuesta" ? "expired" : "rejected", "reintento")
}

// Mails (sin await: el mail nunca frena ni rompe el pedido)
async function mailFor(order, kind, extra = {}) {
    try {
        const [tenant, branch] = await Promise.all([
            Tenant.findOne({ _id: order.tenantId }).select("name").lean(),
            Branch.findOne({ _id: order.branchId, tenantId: order.tenantId }).select("name address timezone defaultLanguage").lean(),
        ])
        const payload = { order, restaurant: tenant?.name || "", branch, link: statusLink(order._id), reorderLink: `${statusLink(order._id)}&r=1`, extra }
        const r = await mails.send(kind, payload)
        await addEvent(order._id, r.sent ? `mail_${kind}` : `mail_${kind}_failed`, "")
    } catch (error) {
        console.error("Mail pedido online 🔴", error?.message)
    }
}

// Aceptado y cobrado: comanda a cocina, cobro y venta (métricas y caja), club y mail.
// Idempotente: cada paso tiene su clave (si se corta, el barrido lo completa).
async function finalizeAccepted(order) {
    const o = await OnlineOrder.findOneAndUpdate(
        { _id: order._id, status: { $in: ["accepting", "accepted"] } },
        { $set: { status: "accepted", lockedUntil: null, "stripe.capturedAt": order.stripe?.capturedAt || new Date() } },
        { returnDocument: "after" }
    ).lean()
    if (!o) return null
    const now = new Date()
    const label = `#${o.code}`.slice(0, 12)
    const by = o.decision?.by || { id: null, name: "Pedido online" }
    // 1) Comanda para cocina y barra (como una de mesa)
    let orderId = o.orderId
    if (!orderId) {
        const opId = `online-${o._id}`
        let k = await Order.findOne({ tenantId: o.tenantId, clientOpId: opId }).select("_id").lean()
        if (!k) {
            const printCtx = await loadPrintCtx(o.tenantId, o.branchId)
            const targets = printTargetsFor(o.lines, null, printCtx, [])
            try {
                k = await Order.create({
                    tenantId: o.tenantId, branchId: o.branchId, sessionId: o._id, tableKey: "online", clientOpId: opId,
                    lines: o.lines.map((l) => ({ ...l, held: false })), totalCents: o.subtotalCents,
                    sentBy: { id: null, name: `Online ${o.channel === "delivery" ? "envío" : "retiro"}` },
                    printTargets: targets.map(({ station, printerId, printerName, how }) => ({ station, printerId, printerName, how })),
                })
            } catch (error) {
                if (error?.code !== 11000) throw error
                k = await Order.findOne({ tenantId: o.tenantId, clientOpId: opId }).select("_id").lean()
            }
        }
        orderId = k._id
        await OnlineOrder.updateOne({ _id: o._id }, { $set: { orderId } })
    }
    // 2) Cobro (mismo registro que los de mesa: métricas, caja y devoluciones desde caja)
    let paymentId = o.paymentId
    if (!paymentId) {
        const opId = `online-${o._id}`
        let p = await Payment.findOne({ tenantId: o.tenantId, clientOpId: opId }).select("_id").lean()
        if (!p) {
            try {
                p = await Payment.create({
                    tenantId: o.tenantId, branchId: o.branchId, sessionId: o._id, channel: o.channel, tableKey: "online", tableLabel: label,
                    method: "card", provider: "stripe", status: "succeeded", currency: o.currency, amountCents: o.totalCents, tipCents: 0,
                    stripe: { paymentIntentId: o.stripe?.paymentIntentId || null, livemode: o.stripe?.livemode ?? null },
                    applied: true, clientOpId: opId, createdBy: by, paidAt: o.stripe?.capturedAt || now,
                    events: [{ type: "paid", at: now, note: `Pedido online ${label} aceptado` }],
                })
            } catch (error) {
                if (error?.code !== 11000) throw error
                p = await Payment.findOne({ tenantId: o.tenantId, clientOpId: opId }).select("_id").lean()
            }
        }
        paymentId = p._id
        await OnlineOrder.updateOne({ _id: o._id }, { $set: { paymentId } })
    }
    // 3) Venta (balances y métricas del local)
    let saleId = o.saleId
    if (!saleId) {
        let s = await Sale.findOne({ tenantId: o.tenantId, sessionId: o._id }).select("_id").lean()
        if (!s) {
            const items = new Map()
            for (const l of o.lines) {
                if (l.setRef && l.kind === "item") continue // los platos del menú van dentro del menú
                const k = `${l.kind}:${l.itemId}`
                const cur = items.get(k) || { kind: l.kind, itemId: l.itemId, name: l.name, qty: 0, totalCents: 0 }
                cur.qty += l.qty
                cur.totalCents += l.unitCents * l.qty
                items.set(k, cur)
            }
            s = await Sale.create({
                tenantId: o.tenantId, branchId: o.branchId, sessionId: o._id, channel: o.channel, tableLabel: label, guests: 0,
                currency: o.currency, openedAt: o.createdAt, closedAt: now,
                totalCents: o.totalCents, paidCents: o.totalCents, tipCents: 0,
                payments: [{ method: "card", amountCents: o.totalCents, tipCents: 0, at: now, paymentId }],
                items: [...items.values()].slice(0, 200),
                discountCents: o.discountCents || 0,
                discount: o.discount ? { kind: o.discount.kind, couponId: o.discount.couponId || undefined, points: o.discount.points || 0, label: o.discount.label } : null,
                openedBy: { id: null, name: "Pedido online" },
            })
        }
        saleId = s._id
        await OnlineOrder.updateOne({ _id: o._id }, { $set: { saleId } })
        await Payment.updateOne({ _id: paymentId }, { $set: { saleId } })
    }
    // 4) Club: canjea el cupón reservado y suma puntos / sellos al socio (idempotente por venta)
    try {
        const pseudo = {
            _id: o._id, branchId: o.branchId, paidCents: Math.max(0, o.totalCents - (o.deliveryFeeCents || 0)),
            discount: o.discount ? { kind: o.discount.kind, couponId: o.discount.couponId, amountCents: o.discountCents } : null,
            club: o.customer?.clubMember && o.customer?.customerId ? { customerId: o.customer.customerId } : null, closedBy: null,
        }
        await require("./loyaltyRouter").onSessionClosed(pseudo, saleId)
    } catch (e) { console.error("Club · pedido online 🔴", e?.message) }
    // 5) Envío: se crea el reparto con el PIN de entrega (va en el mail y en la pantalla del cliente)
    let extra = {}
    if (o.channel === "delivery") {
        try { extra = (await deliveryHooks()?.onAccepted(o)) || {} } catch (e) { console.error("Reparto · crear 🔴", e?.message) }
    }
    // 6) Mail al cliente (una sola vez)
    const sent = await OnlineOrder.findOneAndUpdate({ _id: o._id, "mailed.accepted": false }, { $set: { "mailed.accepted": true } }).select("_id").lean()
    if (sent) mailFor(await OnlineOrder.findById(o._id).lean(), "accepted", extra)
    await addEvent(o._id, "accepted", `cobrado ${o.totalCents}`)
    console.info(`Pedido online · aceptado · #${o.code} · ${o.totalCents}`)
    return o
}

// Entregado: el pedido sale de la bandeja y la comanda de cocina se borra sola en 30 días
async function completeOrder(filter, byName) {
    const o = await OnlineOrder.findOneAndUpdate(
        { ...filter, status: { $in: ["accepted", "ready"] } },
        { $set: { status: "completed", completedAt: new Date() } },
        { returnDocument: "after" }
    ).lean()
    if (!o) return null
    if (o.orderId) await Order.updateOne({ _id: o.orderId, tenantId: o.tenantId }, { $set: { expireAt: new Date(Date.now() + ORDER_KEEP_MS) } })
    await addEvent(o._id, "completed", String(byName || "").slice(0, 80))
    return o
}

// Progreso en cocina (cuántas líneas ya están listas)
async function kitchenProgress(orders) {
    const ids = orders.filter((o) => o.orderId).map((o) => o.orderId)
    if (!ids.length) return new Map()
    const ks = await Order.find({ _id: { $in: ids } }).select("lines.kind lines.kitchen lines.qty lines.voidedQty lines.voided").lean()
    return new Map(ks.map((k) => {
        const ls = k.lines.filter((l) => l.kind !== "set" && !l.voided)
        return [String(k._id), { total: ls.length, ready: ls.filter((l) => l.kitchen?.status === "listo").length, missing: ls.filter((l) => l.kitchen?.status === "sin_stock").length }]
    }))
}

// Cuántos esperan respuesta (para el número y la alarma de la caja)
onlineRouter.get("/device/online/count", ...desk, async (req, res) => {
    try {
        sweep(scope(req)).catch((e) => console.error("Online barrido 🔴", e?.message))
        const [pending, active] = await Promise.all([
            OnlineOrder.find({ ...scope(req), status: { $in: ["pending", "accepting"] } }).select("acceptBy").sort({ acceptBy: 1 }).limit(50).lean(),
            OnlineOrder.countDocuments({ ...scope(req), status: { $in: ["accepted", "ready"] } }),
        ])
        res.set("Cache-Control", "no-store")
        // Repartos que piden atención (no había nadie, PIN bloqueado, incidencia, emergencia)
        const attention = (await deliveryHooks()?.attentionCount(scope(req)).catch(() => 0)) || 0
        return res.status(200).json({ pending: pending.length, active, attention, nextDeadline: pending[0]?.acceptBy || null })
    } catch (error) { return fail(res, "Online count", error) }
})

onlineRouter.get("/device/online/orders", ...desk, async (req, res) => {
    try {
        await sweep(scope(req))
        const since = new Date(Date.now() - 18 * 3600e3)
        const [open, done, branch] = await Promise.all([
            OnlineOrder.find({ ...scope(req), status: { $in: ACTIVE } }).sort({ createdAt: 1 }).limit(100).lean(),
            OnlineOrder.find({ ...scope(req), status: { $in: ["completed", "rejected", "expired", "review"] }, updatedAt: { $gt: since } }).sort({ updatedAt: -1 }).limit(30).lean(),
            Branch.findOne({ _id: req.device.branchId, tenantId: req.device.tenantId }).select("ordering timezone").lean(),
        ])
        const settings = await loadSettings(req.device.tenantId)
        const kitchen = await kitchenProgress(open)
        // Reparto de cada envío (repartidor, estado, PIN bloqueado, incidencias)
        const dispatch = (await deliveryHooks()?.deskFor([...open, ...done].filter((o) => o.channel === "delivery").map((o) => o._id), req.device.tenantId)) || new Map()
        res.set("Cache-Control", "no-store")
        return res.status(200).json({
            currency: serverCurrency(), timezone: branch?.timezone || "UTC", delivery: !!deliveryHooks()?.moduleOn(req.restaurant),
            defaultReadyMin: branchCfg(settings, req.device.branchId).defaultReadyMin,
            paused: branch?.ordering?.pausedUntil && new Date(branch.ordering.pausedUntil) > new Date() ? { until: branch.ordering.pausedUntil, reason: branch.ordering.pauseReason || "" } : null,
            enabled: !!branch?.ordering?.enabled,
            open: open.map((o) => ({ ...orderDesk(o, o.orderId ? kitchen.get(String(o.orderId)) : null), dispatch: dispatch.get(String(o._id)) || null })),
            done: done.map((o) => ({ ...orderDesk(o, null), dispatch: dispatch.get(String(o._id)) || null })),
        })
    } catch (error) { return fail(res, "Online desk list", error) }
})

// ── Aceptar: se cobra (captura) y sale a cocina ──────────────────────────────
const acceptSchema = z.strictObject({ readyMinutes: z.number().int().min(0).max(240), pin: pinSchema })
onlineRouter.post("/device/online/orders/:orderId/accept", ...desk, validOrder, async (req, res) => {
    const parsed = acceptSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        if (!(await staffPin(req, res, parsed.data.pin))) return
        const now = new Date()
        // Atómico: solo si sigue pendiente y dentro del plazo (dos equipos a la vez → uno gana)
        const claimed = await OnlineOrder.findOneAndUpdate(
            { _id: req.params.orderId, ...scope(req), status: "pending", acceptBy: { $gt: now } },
            { $set: { status: "accepting", lockedUntil: new Date(now.getTime() + LOCK_MS), decision: { at: now, by: who(req), readyMinutes: parsed.data.readyMinutes, readyAt: new Date(now.getTime() + parsed.data.readyMinutes * 60_000), unavailable: [] } } },
            { returnDocument: "after" }
        ).lean()
        if (!claimed) {
            const cur = await OnlineOrder.findOne({ _id: req.params.orderId, ...scope(req) }).lean()
            if (!cur) return res.status(404).json({ code: "NOT_FOUND" })
            if (cur.status === "pending") { await expireOrder(cur); return res.status(409).json({ code: "ORDER_EXPIRED" }) }
            return res.status(409).json({ code: "ORDER_CHANGED", order: orderDesk(cur, null) })
        }
        const cap = await require("./stripeRouterOnline").capture(claimed)
        if (!cap.ok) {
            if (cap.final) {
                // La autorización ya no sirve (venció o se canceló): se cierra sin cobrar y se avisa al cliente
                await OnlineOrder.updateOne({ _id: claimed._id, status: "accepting" }, { $set: { status: "rejecting", decision: { ...claimed.decision, reasonCode: "pago", reason: "" } } })
                await closeUnpaid({ ...claimed, status: "rejecting" }, "expired", `no se pudo cobrar: ${cap.code}`)
                return res.status(409).json({ code: "PAYMENT_FAILED" })
            }
            await OnlineOrder.updateOne({ _id: claimed._id, status: "accepting" }, { $set: { status: "pending", lockedUntil: null, decision: null } })
            return res.status(502).json({ code: "STRIPE_ERROR" })
        }
        await finalizeAccepted({ ...claimed, stripe: { ...claimed.stripe, capturedAt: new Date() } })
        console.info(`Pedido online · aceptado por ${req.staff.name} · #${claimed.code}`)
        const o = await OnlineOrder.findById(claimed._id).lean()
        return res.status(200).json({ order: orderDesk(o, null) })
    } catch (error) { return fail(res, "Online accept", error) }
})

// ── Rechazar: se libera la tarjeta, vuelve el descuento y se avisa el motivo ──
const rejectSchema = z.strictObject({
    reasonCode: z.enum(REJECT_REASONS),
    note: text(LIMITS.note).optional().default(""),
    unavailableItemIds: z.array(objectId).max(LIMITS.cartLines).optional().default([]),
    pin: pinSchema,
}).refine((v) => v.reasonCode !== "otro" || v.note.length >= 3, "Detalle")
  .refine((v) => v.reasonCode !== "sin_stock" || v.unavailableItemIds.length > 0, "Qué falta")
onlineRouter.post("/device/online/orders/:orderId/reject", ...desk, validOrder, async (req, res) => {
    const parsed = rejectSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        if (!(await staffPin(req, res, parsed.data.pin))) return
        const cur = await OnlineOrder.findOne({ _id: req.params.orderId, ...scope(req) }).select("lines status").lean()
        if (!cur) return res.status(404).json({ code: "NOT_FOUND" })
        // Lo que no hay: solo platos de ESTE pedido (con su nombre del pedido)
        const names = new Map(cur.lines.filter((l) => l.kind === "item").map((l) => [String(l.itemId), l.name]))
        const unavailable = [...new Set(parsed.data.unavailableItemIds)].filter((id) => names.has(id)).map((id) => ({ itemId: oid(id), name: names.get(id) }))
        if (parsed.data.reasonCode === "sin_stock" && !unavailable.length) return bad(res)
        const now = new Date()
        const claimed = await OnlineOrder.findOneAndUpdate(
            { _id: req.params.orderId, ...scope(req), status: "pending" },
            { $set: { status: "rejecting", lockedUntil: new Date(now.getTime() + LOCK_MS), decision: { at: now, by: who(req), reasonCode: parsed.data.reasonCode, reason: parsed.data.note, unavailable } } },
            { returnDocument: "after" }
        ).lean()
        if (!claimed) return res.status(409).json({ code: "ORDER_CHANGED" })
        await closeUnpaid(claimed, "rejected", `${parsed.data.reasonCode} · ${req.staff.name}`)
        // Lo que no hay se marca agotado en este local (cocina lo puede desmarcar desde su pantalla)
        if (unavailable.length) await MenuItem.updateMany({ _id: { $in: unavailable.map((u) => u.itemId) }, tenantId: req.device.tenantId }, { $addToSet: { soldOutIn: oid(req.device.branchId) } })
        const o = await OnlineOrder.findById(claimed._id).lean()
        return res.status(200).json({ order: orderDesk(o, null) })
    } catch (error) { return fail(res, "Online reject", error) }
})

// ── Listo para retirar / para salir ──────────────────────────────────────────
onlineRouter.post("/device/online/orders/:orderId/ready", ...desk, validOrder, async (req, res) => {
    if (!z.strictObject({}).safeParse(req.body || {}).success) return bad(res)
    try {
        const o = await OnlineOrder.findOneAndUpdate(
            { _id: req.params.orderId, ...scope(req), status: "accepted" },
            { $set: { status: "ready", readyAt: new Date() } },
            { returnDocument: "after" }
        ).lean()
        if (!o) return res.status(409).json({ code: "ORDER_CHANGED" })
        await addEvent(o._id, "ready", req.staff.name)
        const sent = await OnlineOrder.findOneAndUpdate({ _id: o._id, "mailed.ready": false }, { $set: { "mailed.ready": true } }).select("_id").lean()
        if (sent) mailFor(o, "ready")
        return res.status(200).json({ order: orderDesk(o, null) })
    } catch (error) { return fail(res, "Online ready", error) }
})

// ── Entregado ─────────────────────────────────────────────────────────────────
onlineRouter.post("/device/online/orders/:orderId/complete", ...desk, validOrder, async (req, res) => {
    if (!z.strictObject({}).safeParse(req.body || {}).success) return bad(res)
    try {
        // Un envío con repartidor se cierra en el reparto (con el PIN del cliente), no desde acá
        if (await deliveryHooks()?.hasActive(req.params.orderId)) return res.status(409).json({ code: "USE_DELIVERY" })
        const o = await completeOrder({ _id: req.params.orderId, ...scope(req) }, req.staff.name)
        if (!o) return res.status(409).json({ code: "ORDER_CHANGED" })
        return res.status(200).json({ order: orderDesk(o, null) })
    } catch (error) { return fail(res, "Online complete", error) }
})

// ── Pausar los pedidos online del local un rato (se llenó la cocina) ─────────
const pauseSchema = z.strictObject({ minutes: z.union([z.literal(0), z.literal(15), z.literal(30), z.literal(60), z.literal(120)]), pin: pinSchema })
onlineRouter.post("/device/online/pause", ...desk, async (req, res) => {
    const parsed = pauseSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        if (!(await staffPin(req, res, parsed.data.pin))) return
        const until = parsed.data.minutes ? new Date(Date.now() + parsed.data.minutes * 60_000) : null
        await Branch.updateOne({ _id: req.device.branchId, tenantId: req.device.tenantId }, { $set: { "ordering.pausedUntil": until, "ordering.pauseReason": until ? `Pausado desde caja por ${req.staff.name}` : null } })
        console.info(`Pedidos online · ${until ? `pausa ${parsed.data.minutes} min` : "reanudados"} · por ${req.staff.name}`)
        return res.status(200).json({ paused: until ? { until, reason: "" } : null })
    } catch (error) { return fail(res, "Online pause", error) }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Panel del dueño: configuración
// ═════════════════════════════════════════════════════════════════════════════
const settingsSchema = z.strictObject({
    setsEnabled: z.boolean(),
    branches: z.array(z.strictObject({
        branchId: objectId,
        acceptTimeoutMin: z.number().int().min(3).max(60),
        deliveryFeeCents: z.number().int().min(0).max(10_000_000),
        minOrderCents: z.number().int().min(0).max(100_000_000),
        defaultReadyMin: z.number().int().min(5).max(180),
        origin: z.strictObject({ lat: z.number().finite().min(-90).max(90), lng: z.number().finite().min(-180).max(180) }).nullable(),
        deliveryRadiusKm: z.number().finite().min(0).max(50).refine((n) => Math.abs(n * 10 - Math.round(n * 10)) < 1e-9, "un decimal"),
        allowUnverified: z.boolean(),
    }).refine((b) => !(b.deliveryRadiusKm > 0) || !!b.origin, "Con radio hace falta la ubicación del local")
      .refine((b) => !b.origin || !(b.origin.lat === 0 && b.origin.lng === 0), "0,0 no es una ubicación real")).max(40),
})
const ownerModule = async (req, res, next) => {
    try {
        const t = await Tenant.findOne({ _id: req.tenant.tenantId }).select("modules").lean()
        return onlineOn(t) ? next() : res.status(409).json({ code: "MODULE_REQUIRED", module: MODULE })
    } catch (error) { return fail(res, "Online owner module", error) }
}
onlineRouter.get("/admin/online/settings", ...ownerGuards, ownerModule, async (req, res) => {
    try {
        const tenantId = req.tenant.tenantId
        const [settings, branches] = await Promise.all([
            loadSettings(tenantId),
            Branch.find({ tenantId, status: "active" }).select("name ordering.enabled").sort({ createdAt: 1 }).limit(40).lean(),
        ])
        return res.status(200).json({
            currency: serverCurrency(), stripe: require("./stripeRouterOnline").stripeEnabled(), setsEnabled: settings.setsEnabled,
            branches: branches.map((b) => ({ id: String(b._id), name: b.name, orderingEnabled: !!b.ordering?.enabled, ...branchCfg(settings, b._id) })),
        })
    } catch (error) { return fail(res, "Online settings", error) }
})
onlineRouter.put("/admin/online/settings", ...ownerGuards, ownerModule, ownerSign("online"), async (req, res) => {
    const parsed = settingsSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const tenantId = req.tenant.tenantId
        const ids = [...new Set(parsed.data.branches.map((b) => b.branchId))]
        if (ids.length !== parsed.data.branches.length) return bad(res)
        if (ids.length && (await Branch.countDocuments({ _id: { $in: ids.map(oid) }, tenantId })) !== ids.length) return res.status(400).json({ code: "INVALID_BRANCHES" })
        await OnlineSettings.updateOne(
            { tenantId },
            { $set: { setsEnabled: parsed.data.setsEnabled, branches: parsed.data.branches.map((b) => ({ ...b, branchId: oid(b.branchId) })), updatedAt: new Date() }, $setOnInsert: { tenantId } },
            { upsert: true, runValidators: true }
        )
        await audit(req, "online", "ok", `pedidos online: menús ${parsed.data.setsEnabled ? "sí" : "no"} · ${parsed.data.branches.map((b) => `${b.branchId.slice(-4)} ${b.acceptTimeoutMin}min envío ${b.deliveryFeeCents} radio ${b.deliveryRadiusKm}km${b.allowUnverified ? " sin ubicación ok" : ""}`).join(" · ")}`)
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Online settings save", error) }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Para la pantalla de cocina: los pedidos online aceptados como "mesas"
// ═════════════════════════════════════════════════════════════════════════════
async function kitchenSessions(sc) {
    const list = await OnlineOrder.find({ ...sc, status: { $in: ["accepted", "ready"] }, orderId: { $ne: null } }).select("_id code channel").limit(100).lean()
    return list.map((o) => ({ _id: o._id, tableKey: "online", tableLabel: `${o.channel === "delivery" ? "Envío" : "Retiro"} #${o.code}`, guests: 0 }))
}

// Barrido periódico: los vencidos se rechazan solos aunque ninguna caja esté abierta
if (process.env.NODE_ENV !== "test") {
    const t = setInterval(() => sweep({}, true).catch((e) => console.error("Online barrido 🔴", e?.message)), 30_000)
    t.unref?.()
}

module.exports = onlineRouter
module.exports.internals = {
    loadTenant, onlineOn, needsOnline, optionalCustomer, quoteContext, cartSchema, clubFor, pointsQuote, couponAmountOnline, couponLabel,
    releaseDiscount, statusToken, statusLink, tokenOk, addEvent, mailFor, finalizeAccepted, expireOrder, closeUnpaid, sweep, orderPublic,
    locationSchema, deliveryCheck, haversineKm, loadSettings, branchCfg, completeOrder, PAID,
    MAX_ONLINE_CENTS, LIMITS,
}
module.exports.kitchenSessions = kitchenSessions