// ─────────────────────────────────────────────────────────────────────────────
// Club de fidelización (módulo "fidelizacion").
//
// Tres puertas, cada una con su autenticación:
//   /club/...                  cliente con cuenta (cookie de Firebase, rol "cliente")
//   /device/...club...         equipos del local (firma del equipo + empleado + su clave)
//   /admin/loyalty...          dueño (token + clave de firma para cambiar la configuración)
//
// Reglas que el servidor hace cumplir (el front solo muestra):
//   - Sin el módulo comprado no responde nada útil (403 MODULE_REQUIRED / available:false).
//   - Para entrar al club: email verificado, nombre, apellido y teléfono, y aceptar las bases.
//   - El QR del cliente dura 2 minutos y sirve una sola vez (ClubTokenSchema).
//   - El camarero NO suma visitas ni puntos: solo vincula al cliente. Sellos y puntos
//     los calcula el servidor al cerrar la mesa, con lo cobrado de verdad.
//   - Un solo descuento por cuenta (cupón o puntos), aplicado antes del primer cobro.
//   - Todo saldo se mueve con operaciones atómicas y queda en LoyaltyLedger.
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const crypto = require("crypto")
const mongoose = require("mongoose")
const { z } = require("zod")
const { rateLimit } = require("express-rate-limit")
const loyaltyRouter = express.Router()

const Tenant = require("../models/TenantSchema")
const Branch = require("../models/BranchSchema")
const Customer = require("../models/CustomerSchema")
const Coupon = require("../models/CouponSchema")
const LoyaltyLedger = require("../models/LoyaltyLedgerSchema")
const ClubToken = require("../models/ClubTokenSchema")
const TableSession = require("../models/TableSessionSchema")
const Order = require("../models/OrderSchema")
const Sale = require("../models/SaleSchema")
const { MenuItem } = require("../models/MenuItemSchema")
const { serverCurrency } = Tenant
const verifyToken = require("../middleware/authMiddleware")
const { clientKey } = require("../middleware/rateLimitMiddleware")
const { ownerGuards, ownerSign } = require("../middleware/ownerGuard")
const { audit } = require("../middleware/requireSignature")
const { deviceAuth, requireStaff, deviceLimiter, checkEmployeePin } = require("./deviceRouter")
const { sendClubCoupon } = require("./contactRouter")
const { recordConsent } = require("../models/LegalConsentSchema")
const { line } = require("../utils/validators")

const esProduccion = process.env.NODE_ENV === "production"
const MODULE = "fidelizacion"
const SALA_ROLES = ["camarero", "encargado", "caja", "admin"]
const DESK_ROLES = ["caja", "admin"]
const OBJECT_ID = /^[a-f0-9]{24}$/i
const TABLE_KEY = /^[a-z0-9-]{1,24}$/
const TERMS_VERSION = "2026-12"
const WINBACK_VALID_DAYS = 7 // fijo: "te extrañamos" dura una semana
const CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ" // sin 0/O ni 1/I: no se confunden al dictarlo
const QR_PREFIX = "DDCLUB1."
const QR_RE = /^DDCLUB1\.([A-Za-z0-9_-]{43})$/
const CODE_RE = /^[23456789A-HJ-NP-Z]{8}$/
const LINK_FAIL_MAX = 8
const LINK_FAIL_WINDOW_MS = 15 * 60 * 1000

// ═════════════════════════════════════════════════════════════════════════════
//  Ayudas
// ═════════════════════════════════════════════════════════════════════════════
const sha256 = (v) => crypto.createHash("sha256").update(String(v)).digest("hex")
const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString("base64url")
const randomCode = (n = 8) => Array.from({ length: n }, () => CODE_ALPHABET[crypto.randomInt(CODE_ALPHABET.length)]).join("")
const bad = (res) => res.status(400).json({ code: "VALIDATION_ERROR" })
const fail = (res, label, error) => {
    console.error(`${label} 🔴`, error?.message)
    if (!res.headersSent) res.status(500).json({ code: "INTERNAL_ERROR" })
}
const pendingIs = (n) => (n ? n : { $in: [0, null] })
const cleanUrl = (v) => String(v || "").trim().replace(/^(["'])(.*)\1$/, "$2").replace(/\/+$/, "")
const frontUrl = () => cleanUrl(process.env.FRONT_END)
const apiUrl = () => cleanUrl(process.env.PUBLIC_API_URL || process.env.BACKEND_RENDER_URL || process.env.API_BACKEND_URL)
const TRUST_CF = String(process.env.BEHIND_CLOUDFLARE || "").trim() === "true"
const clientIp = (req) => String((TRUST_CF && req.headers["cf-connecting-ip"]) || req.ip || "").slice(0, 64)

// Día local (YYYY-MM-DD) en la zona del local
const dayIn = (tz, date = new Date()) => {
    try { return new Intl.DateTimeFormat("en-CA", { timeZone: tz, year: "numeric", month: "2-digit", day: "2-digit" }).format(date) }
    catch { return date.toISOString().slice(0, 10) }
}
// Vence al terminar el día local que cae `days` días después de hoy
function endOfLocalDay(tz, days) {
    const { localToUtc } = require("./reservationRouter")
    const target = dayIn(tz, new Date(Date.now() + days * 86_400_000))
    const [y, m, d] = target.split("-").map(Number)
    const next = new Date(Date.UTC(y, m - 1, d + 1)).toISOString().slice(0, 10)
    return localToUtc(next, "00:00", tz) || new Date(Date.now() + (days + 1) * 86_400_000)
}

// ── Restaurante y configuración (con caché corta; se borra al guardar) ────────
let tenantCache = { at: 0, value: null }
async function loadTenant(force = false) {
    if (!force && tenantCache.value && Date.now() - tenantCache.at < 15_000) return tenantCache.value
    const t = await Tenant.findOne({ status: "active" }).select("_id name modules loyalty").lean()
    tenantCache = { at: Date.now(), value: t }
    return t
}
const forgetTenant = () => { tenantCache = { at: 0, value: null } }
const moduleOn = (t) => !!t && (t.modules || []).includes(MODULE)
const clubNameOf = (t) => (t?.loyalty?.clubName || "").trim() || `Club ${t?.name || ""}`.trim()
const settingsOf = (t) => t?.loyalty || {}
const anyFeature = (s) => !!(s.stamps?.enabled || s.points?.enabled || s.coupons?.welcome?.enabled || s.coupons?.birthday?.enabled || s.coupons?.winback?.enabled)

// Zona horaria del restaurante para el club: la del primer local activo
let tzCache = { at: 0, value: "UTC" }
async function clubTimezone() {
    if (Date.now() - tzCache.at < 10 * 60_000) return tzCache.value
    const b = await Branch.findOne({ status: "active" }).sort({ createdAt: 1 }).select("timezone").lean()
    tzCache = { at: Date.now(), value: b?.timezone || "UTC" }
    return tzCache.value
}

// "Ana G." — lo que ve el personal (nunca el email ni el teléfono)
const shortName = (c) => [c.firstName, c.lastName ? `${c.lastName[0]}.` : ""].filter(Boolean).join(" ").slice(0, 80) || "Cliente"

const ledger = (entry) => LoyaltyLedger.create(entry).catch((e) => {
    if (e?.code !== 11000) console.error("Club · movimiento sin registrar 🟠", e?.message)
})

// Firma de los links de baja (HMAC con una clave derivada del pepper del servidor).
// Derivada con una etiqueta propia: no sirve para nada más que esto.
function unsubKey() {
    const pepper = String(process.env.ADMIN_SIGN_PEPPER || "")
    if (pepper.length < 16) return null
    return crypto.createHmac("sha256", pepper).update("club-unsubscribe-v1").digest()
}
const unsubToken = (customerId) => {
    const key = unsubKey()
    return key ? crypto.createHmac("sha256", key).update(String(customerId)).digest("base64url") : null
}
const unsubValid = (customerId, token) => {
    const expected = unsubToken(customerId)
    if (!expected || typeof token !== "string" || token.length !== expected.length) return false
    return crypto.timingSafeEqual(Buffer.from(token), Buffer.from(expected))
}
const unsubUrl = (customerId) => {
    const t = unsubToken(customerId)
    const base = apiUrl()
    return t && base ? `${base}/club/m/unsubscribe?c=${customerId}&t=${t}` : null
}

// Huella del teléfono (HMAC con clave derivada del pepper): sirve para reconocer
// el mismo teléfono en una cuenta nueva sin guardar el número de una cuenta borrada
function phoneHashOf(phone) {
    const pepper = String(process.env.ADMIN_SIGN_PEPPER || "")
    if (pepper.length < 16 || !phone) return null
    const key = crypto.createHmac("sha256", pepper).update("club-phone-v1").digest()
    return crypto.createHmac("sha256", key).update(String(phone)).digest("hex")
}

// Constancia del consentimiento de los mails (nunca frena la operación, pero se loguea)
async function consent(req, customer, source, marketing) {
    try {
        await recordConsent({
            uid: customer.uid, email: customer.email, source, marketing,
            ip: req ? clientIp(req) : null, userAgent: req ? String(req.headers["user-agent"] || "") : null,
        })
    } catch (error) {
        console.error("Club · constancia de consentimiento 🔴", error?.message)
    }
}

// ═════════════════════════════════════════════════════════════════════════════
//  Cupones: emisión (solo el servidor) y mail
// ═════════════════════════════════════════════════════════════════════════════
function couponOut(c) {
    return {
        id: String(c._id), source: c.source, type: c.type, percent: c.percent ?? null, capCents: c.capCents ?? null,
        fixedCents: c.fixedCents ?? null, itemName: c.itemName || "", minSpendCents: c.minSpendCents || 0,
        status: c.status, code: c.code, expiresAt: c.expiresAt ?? null, createdAt: c.createdAt ?? null,
        redeemedAt: c.redeemed?.at ?? null,
    }
}

// Emite un cupón. key única: si ya existe, devuelve null (no lo duplica).
async function issueCoupon({ tenant, customerId, source, key, reward, minSpendCents = 0, validDays = null, tz }) {
    if (!reward) return null
    const type = reward.type
    if (type === "item" && !reward.menuItemId) return null
    const doc = {
        tenantId: tenant._id, customerId, source, issueKey: key, code: randomCode(8),
        type, minSpendCents: Math.max(0, minSpendCents | 0), channel: "ambos",
        validFrom: new Date(), expiresAt: validDays ? endOfLocalDay(tz || "UTC", validDays) : null,
    }
    if (type === "percent") Object.assign(doc, { percent: reward.percent, capCents: reward.capCents ?? null })
    else if (type === "fixed") Object.assign(doc, { fixedCents: reward.fixedCents })
    else Object.assign(doc, { menuItemId: reward.menuItemId, itemName: reward.itemName || "" })
    try {
        const c = await Coupon.create(doc)
        await ledger({ tenantId: tenant._id, customerId, kind: "coupon_issued", couponId: c._id, note: source, key: `issued:${key}` })
        return c
    } catch (error) {
        if (error?.code === 11000) return null
        throw error
    }
}

// Aviso por mail: solo si la suscripción está CONFIRMADA. Nunca frena nada.
async function mailCoupon(tenant, customerId, coupon) {
    try {
        const c = await Customer.findOne({ _id: customerId, status: "active", "club.joined": true, "marketing.status": "confirmed" })
            .select("email language").lean()
        if (!c || !coupon) return
        const unsubscribeUrl = unsubUrl(customerId)
        if (!unsubscribeUrl) return console.error("Club · sin URL pública o sin pepper: no se manda el cupón 🟠")
        const r = await sendClubCoupon({
            to: c.email, language: c.language, club: clubNameOf(tenant), restaurant: tenant.name, source: coupon.source,
            coupon: { type: coupon.type, percent: coupon.percent, capCents: coupon.capCents, fixedCents: coupon.fixedCents, itemName: coupon.itemName, minSpendCents: coupon.minSpendCents, expiresAt: coupon.expiresAt, code: coupon.code },
            currency: serverCurrency(), timezone: await clubTimezone(), unsubscribeUrl, accountUrl: frontUrl() ? `${frontUrl()}/dashboard` : null,
        })
        if (r.sent) await Coupon.updateOne({ _id: coupon._id }, { $set: { mailedAt: new Date() } })
    } catch (error) {
        console.error("Club · mail de cupón 🟠", error?.message)
    }
}

// Bienvenida: una vez en la vida de la cuenta (welcomeIssuedAt se marca atómico antes de emitir)
async function issueWelcome(tenant, customerId) {
    const cfg = settingsOf(tenant).coupons?.welcome
    if (!cfg?.enabled) return null
    // El mismo teléfono ya cobró una bienvenida en otra cuenta (borrada o no): no hay otra
    const me = await Customer.findById(customerId).select("+phoneHash").lean()
    if (me?.phoneHash && await Customer.exists({ _id: { $ne: customerId }, phoneHash: me.phoneHash, welcomeIssuedAt: { $ne: null } })) {
        await Customer.updateOne({ _id: customerId, welcomeIssuedAt: null }, { $set: { welcomeIssuedAt: new Date() } })
        return null
    }
    const mark = await Customer.updateOne({ _id: customerId, welcomeIssuedAt: null }, { $set: { welcomeIssuedAt: new Date() } })
    if (!(mark.modifiedCount ?? mark.matchedCount)) return null
    return issueCoupon({
        tenant, customerId, source: "welcome", key: `welcome:${customerId}`, reward: cfg.reward,
        minSpendCents: cfg.minSpendCents, validDays: cfg.validDays, tz: await clubTimezone(),
    })
}

// ═════════════════════════════════════════════════════════════════════════════
//  Cálculo de descuentos (siempre acá, con los datos de la base)
// ═════════════════════════════════════════════════════════════════════════════
const activeQty = (l) => (l.voided ? 0 : l.qty - (l.voidedQty || 0))

// Cuánto descuenta un cupón sobre una cuenta (bruto = totalCents sin descuento)
async function couponAmount(coupon, session, scope) {
    const gross = session.totalCents
    if (gross < (coupon.minSpendCents || 0)) return { error: { status: 409, body: { code: "MIN_SPEND", minSpendCents: coupon.minSpendCents } } }
    if (coupon.type === "percent") {
        let amount = Math.floor((gross * coupon.percent) / 100)
        if (coupon.capCents) amount = Math.min(amount, coupon.capCents)
        return { amount }
    }
    if (coupon.type === "fixed") return { amount: Math.min(coupon.fixedCents || 0, gross) }
    // Producto: tiene que estar en la cuenta (una unidad, la de mayor precio si hay varias)
    const orders = await Order.find({ ...scope, sessionId: session._id }).select("_id lines").limit(200).lean()
    let best = null
    for (const o of orders) for (const l of o.lines) {
        if (String(l.itemId) !== String(coupon.menuItemId) || (l.kind || "item") !== "item" || activeQty(l) <= 0 || l.unitCents <= 0) continue
        if (!best || l.unitCents > best.unitCents) best = { orderId: o._id, lineId: l._id, unitCents: l.unitCents }
    }
    if (!best) return { error: { status: 409, body: { code: "ITEM_NOT_IN_ORDER", itemName: coupon.itemName || "" } } }
    return { amount: Math.min(best.unitCents, gross), line: { orderId: best.orderId, lineId: best.lineId } }
}

// Cuánto se puede pagar con puntos en esta cuenta (y cuántos puntos cuesta)
function pointsQuote(customerPoints, gross, cfg) {
    if (!cfg?.enabled) return { amount: 0, points: 0, reason: "disabled" }
    if (customerPoints < cfg.minRedeemPoints) return { amount: 0, points: 0, reason: "min" }
    const byBalance = Math.floor((customerPoints * cfg.pointValueMilli) / 10)
    const byPercent = Math.floor((gross * cfg.maxDiscountPercent) / 100)
    let amount = Math.min(byBalance, byPercent, gross)
    if (cfg.maxDiscountCents) amount = Math.min(amount, cfg.maxDiscountCents)
    if (amount <= 0) return { amount: 0, points: 0, reason: "zero" }
    // Puntos necesarios para cubrir el importe (redondeo hacia arriba: nunca regala de más)
    const points = Math.ceil((amount * 10) / cfg.pointValueMilli)
    return { amount, points: Math.min(points, customerPoints) }
}

// ═════════════════════════════════════════════════════════════════════════════
//  CLIENTE — /club (cookie de sesión, rol "cliente")
// ═════════════════════════════════════════════════════════════════════════════
const byUser = (limit, windowMs) => rateLimit({
    windowMs, limit, standardHeaders: "draft-8", legacyHeaders: false,
    keyGenerator: (req) => (req.user?.uid ? `u:${req.user.uid}` : clientKey(req)),
    message: { code: "TOO_MANY_REQUESTS" },
})
const readLimiter = byUser(120, 60_000)
const profileLimiter = byUser(10, 15 * 60_000)
const joinLimiter = byUser(10, 60 * 60_000)
const qrLimiter = byUser(15, 10 * 60_000)
const mailLimiter = byUser(5, 60 * 60_000)
const publicLimiter = rateLimit({ windowMs: 15 * 60_000, limit: 30, standardHeaders: "draft-8", legacyHeaders: false, keyGenerator: clientKey, message: { code: "TOO_MANY_REQUESTS" } })

const customerGuards = [verifyToken, verifyToken.requireRole("cliente")]

// Módulo comprado (si no, el club no existe para el cliente)
async function needsClubModule(req, res, next) {
    try {
        const t = await loadTenant()
        if (!moduleOn(t)) return res.status(404).json({ code: "CLUB_UNAVAILABLE" })
        req.club = t
        next()
    } catch (error) { return fail(res, "Club módulo", error) }
}

// Ficha del cliente: se crea la primera vez (uid y email SOLO del token verificado)
async function customerOf(req) {
    const uid = req.user.uid
    const email = String(req.user.email || "").toLowerCase().slice(0, 254)
    try {
        return await Customer.findOneAndUpdate(
            { uid },
            { $setOnInsert: { uid }, $set: { email } },
            { upsert: true, returnDocument: "after", runValidators: true }
        ).lean()
    } catch (error) {
        if (error?.code === 11000) return Customer.findOne({ uid }).lean() // dos pedidos a la vez
        throw error
    }
}

const profileComplete = (c) => !!(c.firstName && c.lastName && c.phone)
const profileOut = (c) => ({
    email: c.email, firstName: c.firstName || "", lastName: c.lastName || "", phone: c.phone || "",
    birthday: c.birthday ? { day: c.birthday.day, month: c.birthday.month } : null, birthdayLocked: !!c.birthday,
    language: c.language, complete: profileComplete(c),
})
function clubPublic(t) {
    const s = settingsOf(t)
    const reward = (r) => r && ({ type: r.type, percent: r.percent, capCents: r.capCents ?? null, fixedCents: r.fixedCents, itemName: r.itemName || "" })
    return {
        name: clubNameOf(t),
        stamps: s.stamps?.enabled ? { target: s.stamps.target, minSpendCents: s.stamps.minSpendCents, reward: reward(s.stamps.reward), rewardValidDays: s.stamps.rewardValidDays ?? null } : null,
        points: s.points?.enabled ? {
            earnPerUnit: s.points.earnPerUnitCenti / 100, pointValueCents: s.points.pointValueMilli / 10, minRedeemPoints: s.points.minRedeemPoints,
            maxDiscountPercent: s.points.maxDiscountPercent, maxDiscountCents: s.points.maxDiscountCents ?? null,
        } : null,
        coupons: { welcome: !!s.coupons?.welcome?.enabled, birthday: !!s.coupons?.birthday?.enabled, winback: !!s.coupons?.winback?.enabled },
    }
}

// ── GET /club/me ── todo lo del dashboard del cliente en un pedido ────────────
loyaltyRouter.get("/club/me", ...customerGuards, readLimiter, async (req, res) => {
    res.set("Cache-Control", "no-store")
    try {
        const t = await loadTenant()
        if (!moduleOn(t)) return res.status(200).json({ available: false })
        const c = await customerOf(req)
        const coupons = c.club?.joined
            ? await Coupon.find({ customerId: c._id, $or: [{ status: { $in: ["active", "reserved"] } }, { updatedAt: { $gte: new Date(Date.now() - 60 * 86_400_000) } }] })
                .sort({ status: 1, createdAt: -1 }).limit(30).lean()
            : []
        const now = Date.now()
        const s = settingsOf(t)
        return res.status(200).json({
            available: true,
            currency: serverCurrency(),
            club: clubPublic(t),
            profile: profileOut(c),
            member: {
                joined: !!c.club?.joined, joinedAt: c.club?.joinedAt ?? null,
                stamps: c.stamps || 0, points: c.points || 0,
                pointsValueCents: s.points?.enabled ? Math.max(0, Math.floor(((c.points || 0) * s.points.pointValueMilli) / 10)) : 0,
                visits: c.visits || 0, lastVisitAt: c.lastVisitAt ?? null,
                marketing: c.marketing?.status || "none",
            },
            // Un cupón vencido pero todavía "active" (el proceso corre cada 30 min) se muestra vencido
            coupons: coupons.map((x) => {
                const o = couponOut(x)
                if (o.status === "active" && o.expiresAt && new Date(o.expiresAt).getTime() <= now) o.status = "expired"
                return o
            }),
        })
    } catch (error) {
        return fail(res, "Club me", error)
    }
})

// ── PUT /club/profile ── datos personales ─────────────────────────────────────
// Teléfono en formato internacional (+país): se guarda normalizado (E.164).
const normalizePhone = (v) => String(v).replace(/[\s().-]/g, "")
const profileSchema = z.strictObject({
    firstName: line(1, 60),
    lastName: line(1, 80),
    phone: z.string().max(24).transform(normalizePhone).refine((v) => /^\+[1-9]\d{6,14}$/.test(v), "Teléfono"),
    birthday: z.strictObject({ day: z.number().int().min(1).max(31), month: z.number().int().min(1).max(12) })
        .refine((b) => b.day <= [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][b.month - 1], "Fecha")
        .nullable().optional(),
    language: z.enum(Customer.LANGS).optional(),
})
loyaltyRouter.put("/club/profile", ...customerGuards, profileLimiter, needsClubModule, async (req, res) => {
    const parsed = profileSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    const { firstName, lastName, phone, birthday, language } = parsed.data
    try {
        const c = await customerOf(req)
        const set = { firstName, lastName, phone, phoneHash: phoneHashOf(phone), ...(language ? { language } : {}) }
        // Cumpleaños: se carga una sola vez (si no, se cambiaría para cobrar el cupón varias veces)
        if (birthday) {
            if (c.birthday && (c.birthday.day !== birthday.day || c.birthday.month !== birthday.month)) {
                return res.status(409).json({ code: "BIRTHDAY_LOCKED" })
            }
            if (!c.birthday) Object.assign(set, { birthday, birthdaySetAt: new Date() })
        }
        // Condición birthday: null → si otro pedido lo cargó en el medio, este no lo pisa
        const filter = { _id: c._id, status: "active", ...(set.birthday ? { birthday: null } : {}) }
        let updated
        try {
            updated = await Customer.findOneAndUpdate(filter, { $set: set }, { returnDocument: "after", runValidators: true }).lean()
        } catch (error) {
            if (error?.code === 11000) return res.status(409).json({ code: "PHONE_IN_USE" })
            throw error
        }
        if (!updated) return res.status(409).json({ code: "BIRTHDAY_LOCKED" })
        return res.status(200).json({ profile: profileOut(updated) })
    } catch (error) {
        return fail(res, "Club profile", error)
    }
})

// ── POST /club/join ── entrar al club (formulario completo + documentos legales)
// Tiene que aceptar los tres (cookies, privacidad y términos). Con eso recibe los
// mails del club; se puede dar de baja cuando quiera (dashboard o link del mail).
const joinSchema = z.strictObject({ acceptLegal: z.literal(true) })
loyaltyRouter.post("/club/join", ...customerGuards, joinLimiter, needsClubModule, async (req, res) => {
    const parsed = joinSchema.safeParse(req.body)
    if (!parsed.success) return res.status(400).json({ code: "TERMS_REQUIRED" })
    try {
        const t = req.club
        if (!anyFeature(settingsOf(t))) return res.status(409).json({ code: "CLUB_NOT_CONFIGURED" })
        const c = await customerOf(req)
        if (!profileComplete(c)) return res.status(409).json({ code: "PROFILE_INCOMPLETE" })
        const now = new Date()
        const joined = await Customer.findOneAndUpdate(
            { _id: c._id, status: "active", "club.joined": { $ne: true } },
            {
                $set: {
                    "club.joined": true, "club.joinedAt": now, "club.termsVersion": TERMS_VERSION, "club.termsIp": clientIp(req),
                    "marketing.status": "confirmed", "marketing.confirmedAt": now, "marketing.confirmIp": clientIp(req), "marketing.unsubscribedAt": null,
                },
            },
            { returnDocument: "after" }
        ).lean()
        if (!joined) return res.status(409).json({ code: "ALREADY_MEMBER" })
        await consent(req, joined, "club", true)
        await ledger({ tenantId: t._id, customerId: c._id, kind: "joined", note: `legales vigentes · club ${TERMS_VERSION}` })
        const welcome = await issueWelcome(t, c._id)
        if (welcome) mailCoupon(t, c._id, welcome)
        return res.status(201).json({ ok: true })
    } catch (error) {
        return fail(res, "Club join", error)
    }
})

// ── POST /club/leave ── salir del club (los cupones sin usar se anulan) ───────
loyaltyRouter.post("/club/leave", ...customerGuards, joinLimiter, async (req, res) => {
    if (req.body?.confirm !== true) return bad(res)
    try {
        const t = await loadTenant()
        const c = await customerOf(req)
        if (!c.club?.joined) return res.status(409).json({ code: "NOT_MEMBER" })
        // Un cupón aplicado en una mesa abierta: primero que se cierre o se quite
        if (await Coupon.exists({ customerId: c._id, status: "reserved" })) return res.status(409).json({ code: "COUPON_IN_USE" })
        await Coupon.updateMany({ customerId: c._id, status: "active" }, { $set: { status: "revoked", revokedReason: "baja del club" } })
        await Customer.updateOne({ _id: c._id }, {
            $set: {
                "club.joined": false, stamps: 0, points: 0, lastStampDay: null,
                "marketing.status": "unsubscribed", "marketing.unsubscribedAt": new Date(),
            },
        })
        if (c.marketing?.status === "confirmed") await consent(req, c, "marketing", false)
        if (t) await ledger({ tenantId: t._id, customerId: c._id, kind: "left", delta: -(c.points || 0), note: "baja del club" })
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Club leave", error)
    }
})

// ── POST /club/marketing ── recibir o no los mails del club (pide la contraseña)
const marketingSchema = z.strictObject({ subscribe: z.boolean(), password: z.string().min(1).max(200) })
loyaltyRouter.post("/club/marketing", ...customerGuards, mailLimiter, needsClubModule, async (req, res) => {
    const parsed = marketingSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const c = await customerOf(req)
        if (!c.club?.joined) return res.status(409).json({ code: "NOT_MEMBER" })
        // require diferido: authRouter también usa este archivo (borrar cuenta)
        if (!(await require("./authRouter").confirmPassword(req, res, parsed.data.password))) return
        const subscribe = parsed.data.subscribe
        const now = new Date()
        await Customer.updateOne({ _id: c._id }, {
            $set: subscribe
                ? { "marketing.status": "confirmed", "marketing.confirmedAt": now, "marketing.confirmIp": clientIp(req), "marketing.unsubscribedAt": null }
                : { "marketing.status": "unsubscribed", "marketing.unsubscribedAt": now },
        })
        await consent(req, c, "marketing", subscribe)
        return res.status(200).json({ marketing: subscribe ? "confirmed" : "unsubscribed" })
    } catch (error) {
        return fail(res, "Club marketing", error)
    }
})

// ── Página mínima de la baja (link de los mails) ─────────────────────────────
// La ley pide que darse de baja desde el mail sea simple: no pide contraseña.
// GET muestra un botón y recién el POST da de baja: los antivirus de correo que
// abren todos los links no pueden dar de baja a nadie. HTML fijo, todo escapado,
// sin scripts (la CSP de helmet bloquea cualquier script).
const esc = (v) => String(v).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]))
const PAGE_TEXT = {
    unsubAsk: ["Darte de baja", "Tocá el botón para dejar de recibir los mails del club. Tus cupones y puntos siguen en tu cuenta.", "Darme de baja"],
    unsubOk: ["Baja confirmada", "No te vamos a mandar más mails del club. Tus cupones y puntos siguen en tu cuenta."],
    invalid: ["Link vencido o inválido", "Podés darte de baja desde tu cuenta."],
}
function page(res, status, [title, text, button], action) {
    const account = frontUrl() ? `<p><a href="${esc(frontUrl())}/dashboard">Ir a mi cuenta</a></p>` : ""
    const form = action ? `<form method="post" action="${esc(action)}"><button type="submit">${esc(button)}</button></form>` : account
    res.status(status).set("Cache-Control", "no-store").type("html").send(`<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${esc(title)}</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0A1421;color:#E7F3F7;font:16px/1.6 Arial,sans-serif}main{max-width:460px;padding:32px}h1{font-size:30px;line-height:1.1;font-weight:500;margin:0 0 16px}p{color:#9AA8B6}button{font:500 18px Arial,sans-serif;color:#E7F3F7;background:none;border:0;border-bottom:2px solid #E7F3F7;padding:0 0 6px;cursor:pointer}a{color:#E7F3F7}</style></head>
<body><main><h1>${esc(title)}</h1><p>${esc(text)}</p>${form}</main></body></html>`)
}
const linkParams = (q) => {
    const c = typeof q?.c === "string" && OBJECT_ID.test(q.c) ? q.c : null
    const t = typeof q?.t === "string" && /^[A-Za-z0-9_-]{20,64}$/.test(q.t) ? q.t : null
    return c && t ? { c, t } : null
}
const formBody = express.urlencoded({ extended: false, limit: "1kb" })

loyaltyRouter.get("/club/m/unsubscribe", publicLimiter, (req, res) => {
    const p = linkParams(req.query)
    if (!p || !unsubValid(p.c, p.t)) return page(res, 400, PAGE_TEXT.invalid)
    return page(res, 200, PAGE_TEXT.unsubAsk, `/club/m/unsubscribe?c=${p.c}&t=${p.t}`)
})
// También lo llama el cliente de correo con la baja en un clic (RFC 8058)
loyaltyRouter.post("/club/m/unsubscribe", publicLimiter, formBody, async (req, res) => {
    const p = linkParams(req.query)
    if (!p || !unsubValid(p.c, p.t)) return page(res, 400, PAGE_TEXT.invalid)
    try {
        const before = await Customer.findOneAndUpdate({ _id: p.c, "marketing.status": { $ne: "unsubscribed" } },
            { $set: { "marketing.status": "unsubscribed", "marketing.unsubscribedAt": new Date() } }, { returnDocument: "before" }).select("uid email").lean()
        if (before) await consent(req, before, "marketing", false)
        return page(res, 200, PAGE_TEXT.unsubOk)
    } catch (error) {
        console.error("Club unsubscribe 🔴", error?.message)
        return page(res, 500, PAGE_TEXT.invalid)
    }
})

// ── POST /club/qr ── QR de 2 minutos para que el camarero lo escanee ──────────
loyaltyRouter.post("/club/qr", ...customerGuards, qrLimiter, needsClubModule, async (req, res) => {
    res.set("Cache-Control", "no-store")
    try {
        const c = await customerOf(req)
        if (!c.club?.joined) return res.status(409).json({ code: "NOT_MEMBER" })
        // Un solo QR vivo por cliente
        await ClubToken.deleteMany({ customerId: c._id, usedAt: null })
        for (let i = 0; i < 3; i++) {
            const token = randomToken(32)
            const code = randomCode(8)
            const expiresAt = new Date(Date.now() + ClubToken.TTL_MS)
            try {
                await ClubToken.create({ tenantId: req.club._id, customerId: c._id, tokenHash: sha256(token), codeHash: sha256(code), expiresAt })
                return res.status(201).json({ qr: `${QR_PREFIX}${token}`, code: `${code.slice(0, 4)}-${code.slice(4)}`, expiresAt, ttlSeconds: ClubToken.TTL_MS / 1000 })
            } catch (error) {
                if (error?.code !== 11000) throw error // choque de código (casi imposible): se reintenta
            }
        }
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    } catch (error) {
        return fail(res, "Club qr", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  EQUIPOS DEL LOCAL — vincular, ver la tarjeta y aplicar descuentos
// ═════════════════════════════════════════════════════════════════════════════
const needsSala = (req, res, next) =>
    (req.restaurant.modules || []).includes("sala") ? next() : res.status(403).json({ code: "MODULE_REQUIRED", module: "sala" })
const deviceGuards = [deviceLimiter, deviceAuth, requireStaff(SALA_ROLES), needsSala]
const needsClub = (req, res, next) =>
    (req.restaurant.modules || []).includes(MODULE) ? next() : res.status(403).json({ code: "MODULE_REQUIRED", module: MODULE })
const validTable = (req, res, next) => (TABLE_KEY.test(req.params.tableKey) ? next() : res.status(404).json({ code: "NOT_FOUND" }))
const scope = (req) => ({ tenantId: req.device.tenantId, branchId: req.device.branchId })
const who = (req) => ({ id: new mongoose.Types.ObjectId(req.staff.id), name: req.staff.name })
const isDesk = (req) => req.device.kind === "caja" && DESK_ROLES.includes(req.staff.role)
const pinSchema = z.string().regex(/^\d{4,6}$/)
const openSession = (req) => TableSession.findOne({ ...scope(req), tableKey: req.params.tableKey, status: "open" })

async function staffPin(req, res, pin) {
    const check = await checkEmployeePin(req.staff.id, req.device.tenantId, pin)
    if (!check.ok) { res.status(check.status).json(check.body); return false }
    return true
}

// Intentos fallidos de vincular por equipo (frena probar códigos al azar)
const linkFails = new Map()
function linkLocked(deviceId) {
    const f = linkFails.get(String(deviceId))
    return !!f && f.count >= LINK_FAIL_MAX && Date.now() - f.first < LINK_FAIL_WINDOW_MS
}
function linkFailed(deviceId) {
    const k = String(deviceId)
    const f = linkFails.get(k)
    if (!f || Date.now() - f.first >= LINK_FAIL_WINDOW_MS) linkFails.set(k, { count: 1, first: Date.now() })
    else f.count += 1
    if (linkFails.size > 5000) linkFails.clear()
}
const linkLimiter = rateLimit({
    windowMs: 60_000, limit: 20, standardHeaders: "draft-8", legacyHeaders: false,
    keyGenerator: (req) => `d:${req.device?._id || clientKey(req)}`, message: { code: "TOO_MANY_REQUESTS" },
})

const discountOut = (d) => d && ({ kind: d.kind, label: d.label, amountCents: d.amountCents, points: d.points || 0, at: d.at, by: d.by?.name ?? "" })

// Tarjeta del cliente para el personal: nombre corto, sellos, puntos y cupones usables en sala
async function cardFor(tenant, customerId, session) {
    const s = settingsOf(tenant)
    const c = await Customer.findOne({ _id: customerId, status: "active" }).select("firstName lastName stamps points lastStampDay club").lean()
    if (!c || !c.club?.joined) return null
    const now = new Date()
    const coupons = await Coupon.find({
        customerId, channel: { $in: ["sala", "ambos"] },
        $or: [
            { status: "active", validFrom: { $lte: now }, $and: [{ $or: [{ expiresAt: null }, { expiresAt: { $gt: now } }] }] },
            ...(session?.discount?.couponId ? [{ _id: session.discount.couponId }] : []),
        ],
    }).sort({ expiresAt: 1, createdAt: 1 }).limit(20).lean()
    const today = dayIn(await clubTimezone())
    const gross = session ? session.totalCents + (session.discount?.amountCents || 0) : 0
    const quote = s.points?.enabled ? pointsQuote(c.points || 0, gross, s.points) : null
    return {
        name: shortName(c),
        stamps: s.stamps?.enabled ? { count: c.stamps || 0, target: s.stamps.target, minSpendCents: s.stamps.minSpendCents, stampedToday: c.lastStampDay === today } : null,
        points: s.points?.enabled ? {
            balance: c.points || 0, valueCents: Math.max(0, Math.floor(((c.points || 0) * s.points.pointValueMilli) / 10)),
            minRedeemPoints: s.points.minRedeemPoints, usableCents: quote?.amount || 0, usablePoints: quote?.points || 0,
        } : null,
        coupons: coupons.map(couponOut),
    }
}

// ── GET /device/club/config ── ¿hay club en este restaurante? ─────────────────
loyaltyRouter.get("/device/club/config", ...deviceGuards, async (req, res) => {
    try {
        const t = await loadTenant()
        if (!moduleOn(t)) return res.status(200).json({ enabled: false })
        const s = settingsOf(t)
        return res.status(200).json({
            enabled: anyFeature(s), name: clubNameOf(t),
            stamps: s.stamps?.enabled ? { target: s.stamps.target, minSpendCents: s.stamps.minSpendCents } : null,
            points: !!s.points?.enabled, coupons: !!(s.coupons?.welcome?.enabled || s.coupons?.birthday?.enabled || s.coupons?.winback?.enabled || s.stamps?.enabled),
        })
    } catch (error) {
        return fail(res, "Device club config", error)
    }
})

// ── GET /device/tables/:tableKey/club ── tarjeta del cliente vinculado ────────
loyaltyRouter.get("/device/tables/:tableKey/club", ...deviceGuards, needsClub, validTable, async (req, res) => {
    try {
        const t = await loadTenant()
        const session = await openSession(req).select("_id totalCents paidCents pendingCents club discount").lean()
        if (!session) return res.status(409).json({ code: "TABLE_NOT_OPEN" })
        if (!session.club) return res.status(200).json({ linked: false, discount: discountOut(session.discount) })
        const card = await cardFor(t, session.club.customerId, session)
        return res.status(200).json({
            linked: true, linkedBy: session.club.linkedBy?.name ?? "", linkedAt: session.club.linkedAt,
            card, discount: discountOut(session.discount),
        })
    } catch (error) {
        return fail(res, "Device club card", error)
    }
})

// ── POST /device/tables/:tableKey/club/link ── QR o código del cliente ────────
// El camarero NO suma nada acá: solo deja la mesa a nombre del cliente.
const linkSchema = z.union([
    z.strictObject({ qr: z.string().max(80) }),
    z.strictObject({ code: z.string().max(16) }),
])
loyaltyRouter.post("/device/tables/:tableKey/club/link", ...deviceGuards, needsClub, validTable, linkLimiter, async (req, res) => {
    const parsed = linkSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    if (linkLocked(req.device._id)) return res.status(429).json({ code: "CLUB_LINK_LOCKED", retryAfterMinutes: 15 })
    let field, hash
    if ("qr" in parsed.data) {
        const m = QR_RE.exec(parsed.data.qr.trim())
        if (!m) { linkFailed(req.device._id); return res.status(404).json({ code: "CLUB_TOKEN_INVALID" }) }
        field = "tokenHash"; hash = sha256(m[1])
    } else {
        const code = parsed.data.code.toUpperCase().replace(/[\s-]/g, "")
        if (!CODE_RE.test(code)) { linkFailed(req.device._id); return res.status(404).json({ code: "CLUB_TOKEN_INVALID" }) }
        field = "codeHash"; hash = sha256(code)
    }
    try {
        const t = await loadTenant()
        const session = await openSession(req).select("_id totalCents club discount").lean()
        if (!session) return res.status(409).json({ code: "TABLE_NOT_OPEN" })
        // Atómico: vigente y sin usar. Dos equipos con el mismo QR: uno solo lo usa.
        const token = await ClubToken.findOneAndUpdate(
            { [field]: hash, usedAt: null, expiresAt: { $gt: new Date() } },
            { $set: { usedAt: new Date(), usedBy: req.device._id } },
            { returnDocument: "after" }
        ).lean()
        if (!token) { linkFailed(req.device._id); return res.status(404).json({ code: "CLUB_TOKEN_INVALID" }) }
        const customer = await Customer.findOne({ _id: token.customerId, status: "active", "club.joined": true }).select("firstName lastName").lean()
        if (!customer) return res.status(404).json({ code: "CLUB_TOKEN_INVALID" })
        if (session.club && String(session.club.customerId) !== String(customer._id)) return res.status(409).json({ code: "CLUB_ALREADY_LINKED", name: session.club.name })
        const updated = await TableSession.findOneAndUpdate(
            { _id: session._id, status: "open", $or: [{ club: null }, { "club.customerId": customer._id }] },
            { $set: { club: { customerId: customer._id, name: shortName(customer), linkedAt: new Date(), linkedBy: who(req) } } },
            { returnDocument: "after" }
        ).lean()
        if (!updated) return res.status(409).json({ code: "TABLE_CHANGED" })
        await ledger({ tenantId: t._id, customerId: customer._id, kind: "link", branchId: req.device.branchId, sessionId: session._id, by: who(req), note: `mesa ${req.params.tableKey}` })
        return res.status(200).json({
            linked: true, linkedBy: updated.club?.linkedBy?.name ?? "", linkedAt: updated.club?.linkedAt ?? null,
            card: await cardFor(t, customer._id, updated), discount: discountOut(updated.discount),
        })
    } catch (error) {
        return fail(res, "Device club link", error)
    }
})

// ── POST /device/tables/:tableKey/club/unlink ── sacar al cliente de la mesa ──
loyaltyRouter.post("/device/tables/:tableKey/club/unlink", ...deviceGuards, needsClub, validTable, async (req, res) => {
    const parsed = z.strictObject({ pin: pinSchema }).safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        if (!(await staffPin(req, res, parsed.data.pin))) return
        const r = await TableSession.updateOne({ ...scope(req), tableKey: req.params.tableKey, status: "open", club: { $ne: null }, discount: null }, { $set: { club: null } })
        if (!r.matchedCount) {
            const s = await openSession(req).select("discount club").lean()
            return res.status(409).json({ code: !s ? "TABLE_NOT_OPEN" : s.discount ? "DISCOUNT_APPLIED" : "CLUB_NOT_LINKED" })
        }
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Device club unlink", error)
    }
})

// Condiciones comunes para aplicar un descuento (antes del primer cobro)
async function discountPreconditions(req, res) {
    const session = await openSession(req).select("_id tableKey totalCents paidCents pendingCents club discount").lean()
    if (!session) { res.status(409).json({ code: "TABLE_NOT_OPEN" }); return null }
    if (!session.club) { res.status(409).json({ code: "CLUB_NOT_LINKED" }); return null }
    if (session.discount) { res.status(409).json({ code: "DISCOUNT_ALREADY_APPLIED" }); return null }
    if (session.pendingCents) { res.status(409).json({ code: "PAYMENT_PENDING" }); return null }
    if (session.paidCents > 0) { res.status(409).json({ code: "DISCOUNT_AFTER_PAYMENT" }); return null }
    if (session.totalCents <= 0) { res.status(409).json({ code: "NOTHING_TO_DISCOUNT" }); return null }
    // No acumulable: si caja ya rebajó un precio como descuento o invitación, no entra otro
    const manual = await Order.exists({
        ...scope(req), sessionId: session._id,
        lines: { $elemMatch: { voided: null, priceChanges: { $elemMatch: { reasonCode: { $in: ["descuento", "invitacion"] } } } } },
    })
    if (manual) { res.status(409).json({ code: "OTHER_DISCOUNT" }); return null }
    return session
}
// Deja el descuento en la cuenta: solo si nadie cobró, agregó ni anuló en el medio
const applyToSession = (session, discount) => TableSession.findOneAndUpdate(
    { _id: session._id, status: "open", discount: null, paidCents: 0, pendingCents: pendingIs(0), totalCents: session.totalCents, "club.customerId": session.club.customerId },
    { $set: { discount }, $inc: { totalCents: -discount.amountCents } },
    { returnDocument: "after" }
).lean()

// ── POST /device/tables/:tableKey/club/coupon ── aplicar un cupón ─────────────
const couponSchema = z.strictObject({ couponId: z.string().regex(OBJECT_ID), pin: pinSchema })
loyaltyRouter.post("/device/tables/:tableKey/club/coupon", ...deviceGuards, needsClub, validTable, async (req, res) => {
    const parsed = couponSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        if (!(await staffPin(req, res, parsed.data.pin))) return
        const session = await discountPreconditions(req, res)
        if (!session) return
        const now = new Date()
        // El cupón tiene que ser del cliente vinculado a ESTA mesa (si no, 404: no confirma que exista)
        const coupon = await Coupon.findOne({ _id: parsed.data.couponId, tenantId: req.device.tenantId, customerId: session.club.customerId }).lean()
        if (!coupon) return res.status(404).json({ code: "NOT_FOUND" })
        if (coupon.status !== "active") return res.status(409).json({ code: "COUPON_NOT_ACTIVE", status: coupon.status })
        if ((coupon.expiresAt && coupon.expiresAt <= now) || coupon.validFrom > now) return res.status(409).json({ code: "COUPON_EXPIRED" })
        if (!["sala", "ambos"].includes(coupon.channel)) return res.status(409).json({ code: "COUPON_ONLINE_ONLY" })

        const calc = await couponAmount(coupon, session, scope(req))
        if (calc.error) return res.status(calc.error.status).json(calc.error.body)
        if (!calc.amount || calc.amount < 1) return res.status(409).json({ code: "DISCOUNT_ZERO" })

        // 1) Reserva del cupón (atómico: dos mesas a la vez → una sola lo consigue)
        const reserved = await Coupon.findOneAndUpdate(
            { _id: coupon._id, status: "active", $or: [{ expiresAt: null }, { expiresAt: { $gt: now } }] },
            { $set: { status: "reserved", reserved: { sessionId: session._id, branchId: req.device.branchId, at: now, by: who(req) } } },
            { returnDocument: "after" }
        ).lean()
        if (!reserved) return res.status(409).json({ code: "COUPON_NOT_ACTIVE" })
        const label = coupon.type === "item" ? `Cupón · ${coupon.itemName || "producto"} de regalo`
            : coupon.type === "percent" ? `Cupón · ${coupon.percent}%${coupon.capCents ? " (con tope)" : ""}` : "Cupón · descuento fijo"
        // 2) La cuenta (si cambió en el medio, se libera el cupón)
        const updated = await applyToSession(session, { kind: "coupon", couponId: coupon._id, points: 0, label, amountCents: calc.amount, line: calc.line || null, at: now, by: who(req) })
        if (!updated) {
            await Coupon.updateOne({ _id: coupon._id, status: "reserved", "reserved.sessionId": session._id }, { $set: { status: "active", reserved: null } })
            return res.status(409).json({ code: "TABLE_CHANGED" })
        }
        await ledger({ tenantId: req.device.tenantId, customerId: session.club.customerId, kind: "coupon_applied", couponId: coupon._id, sessionId: session._id, branchId: req.device.branchId, by: who(req), delta: calc.amount })
        console.info(`Club · cupón aplicado · mesa ${req.params.tableKey} · ${calc.amount} · por ${req.staff.name}`)
        return res.status(200).json({ discount: discountOut(updated.discount), totalCents: updated.totalCents })
    } catch (error) {
        return fail(res, "Device club coupon", error)
    }
})

// ── POST /device/tables/:tableKey/club/points ── pagar parte con puntos ───────
loyaltyRouter.post("/device/tables/:tableKey/club/points", ...deviceGuards, needsClub, validTable, async (req, res) => {
    const parsed = z.strictObject({ pin: pinSchema }).safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        if (!(await staffPin(req, res, parsed.data.pin))) return
        const t = await loadTenant()
        const cfg = settingsOf(t).points
        if (!cfg?.enabled) return res.status(409).json({ code: "POINTS_DISABLED" })
        const session = await discountPreconditions(req, res)
        if (!session) return
        const customerId = session.club.customerId
        const c = await Customer.findOne({ _id: customerId, status: "active", "club.joined": true }).select("points").lean()
        if (!c) return res.status(409).json({ code: "CLUB_NOT_LINKED" })
        const q = pointsQuote(c.points || 0, session.totalCents, cfg)
        if (!q.amount) return res.status(409).json({ code: q.reason === "min" ? "POINTS_BELOW_MIN" : "POINTS_ZERO", minRedeemPoints: cfg.minRedeemPoints })

        // 1) Se descuentan los puntos (solo si sigue teniendo esos puntos)
        const took = await Customer.updateOne({ _id: customerId, "club.joined": true, points: { $gte: q.points } }, { $inc: { points: -q.points } })
        if (!(took.modifiedCount ?? took.matchedCount)) return res.status(409).json({ code: "POINTS_CHANGED" })
        const now = new Date()
        // 2) La cuenta; si cambió en el medio, los puntos vuelven
        const updated = await applyToSession(session, { kind: "points", couponId: null, points: q.points, label: `Puntos · ${q.points}`, amountCents: q.amount, line: null, at: now, by: who(req) })
        if (!updated) {
            await Customer.updateOne({ _id: customerId }, { $inc: { points: q.points } })
            return res.status(409).json({ code: "TABLE_CHANGED" })
        }
        await ledger({ tenantId: req.device.tenantId, customerId, kind: "points_redeem", delta: -q.points, sessionId: session._id, branchId: req.device.branchId, by: who(req), note: `${q.amount} de descuento` })
        return res.status(200).json({ discount: discountOut(updated.discount), totalCents: updated.totalCents })
    } catch (error) {
        return fail(res, "Device club points", error)
    }
})

// ── POST /device/tables/:tableKey/club/discount/remove ── quitar el descuento ─
// Antes de cobrar: cualquiera de sala con su clave. Con algo ya cobrado: solo la
// caja con Caja o el dueño (la cuenta sube y el cliente debe más).
loyaltyRouter.post("/device/tables/:tableKey/club/discount/remove", ...deviceGuards, needsClub, validTable, async (req, res) => {
    const parsed = z.strictObject({ pin: pinSchema }).safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const session = await openSession(req).select("_id totalCents paidCents pendingCents club discount").lean()
        if (!session) return res.status(409).json({ code: "TABLE_NOT_OPEN" })
        const d = session.discount
        if (!d) return res.status(409).json({ code: "NO_DISCOUNT" })
        if (session.pendingCents) return res.status(409).json({ code: "PAYMENT_PENDING" })
        if (session.paidCents > 0 && !isDesk(req)) return res.status(403).json({ code: "DISCOUNT_NEEDS_DESK" })
        if (!(await staffPin(req, res, parsed.data.pin))) return

        const updated = await TableSession.findOneAndUpdate(
            { _id: session._id, status: "open", "discount.at": d.at, "discount.amountCents": d.amountCents, pendingCents: pendingIs(0) },
            { $set: { discount: null }, $inc: { totalCents: d.amountCents } },
            { returnDocument: "after" }
        ).lean()
        if (!updated) return res.status(409).json({ code: "TABLE_CHANGED" })
        const customerId = session.club?.customerId
        if (d.kind === "coupon" && d.couponId) {
            await Coupon.updateOne({ _id: d.couponId, status: "reserved", "reserved.sessionId": session._id }, { $set: { status: "active", reserved: null } })
            if (customerId) await ledger({ tenantId: req.device.tenantId, customerId, kind: "coupon_released", couponId: d.couponId, sessionId: session._id, by: who(req) })
        } else if (d.kind === "points" && d.points > 0 && customerId) {
            await Customer.updateOne({ _id: customerId }, { $inc: { points: d.points } })
            await ledger({ tenantId: req.device.tenantId, customerId, kind: "points_release", delta: d.points, sessionId: session._id, by: who(req) })
        }
        return res.status(200).json({ totalCents: updated.totalCents })
    } catch (error) {
        return fail(res, "Device club remove discount", error)
    }
})

// ── GET /device/club/discounts?date= ── descuentos del día (caja) ─────────────
const YMD = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/
loyaltyRouter.get("/device/club/discounts", ...deviceGuards, needsClub, async (req, res) => {
    if (!isDesk(req)) return res.status(403).json({ code: "FORBIDDEN" })
    const date = typeof req.query.date === "string" && YMD.test(req.query.date) ? req.query.date : dayIn(req.branch.timezone || "UTC")
    try {
        const { localToUtc } = require("./reservationRouter")
        const tz = req.branch.timezone || "UTC"
        const from = localToUtc(date, "00:00", tz)
        const [y, m, d] = date.split("-").map(Number)
        const to = localToUtc(new Date(Date.UTC(y, m - 1, d + 1)).toISOString().slice(0, 10), "00:00", tz)
        if (!from || !to) return bad(res)
        const sales = await Sale.find({ ...scope(req), closedAt: { $gte: from, $lt: to }, discountCents: { $gt: 0 } })
            .select("tableLabel closedAt discountCents discount").sort({ closedAt: -1 }).limit(300).lean()
        return res.status(200).json({
            date,
            totalCents: sales.reduce((n, s) => n + s.discountCents, 0),
            list: sales.map((s) => ({ table: s.tableLabel, at: s.closedAt, amountCents: s.discountCents, kind: s.discount?.kind ?? null, label: s.discount?.label ?? "" })),
        })
    } catch (error) {
        return fail(res, "Device club discounts", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Ganchos que llaman tableRouter (al cerrar) y stripeRouter (devoluciones)
// ═════════════════════════════════════════════════════════════════════════════
// Mesa cerrada: canjea el cupón reservado y suma sello y puntos con lo COBRADO.
// Idempotente: el primer llamado marca la venta como procesada (atómico).
async function onSessionClosed(session, saleId) {
    const t = await loadTenant()
    if (!t) return
    const d = session.discount
    if (d?.kind === "coupon" && d.couponId) {
        const r = await Coupon.updateOne(
            { _id: d.couponId, status: "reserved", "reserved.sessionId": session._id },
            { $set: { status: "redeemed", redeemed: { sessionId: session._id, saleId, branchId: session.branchId, discountCents: d.amountCents, at: new Date(), by: session.closedBy || null } } }
        )
        if ((r.modifiedCount ?? r.matchedCount) && session.club?.customerId) {
            await ledger({ tenantId: t._id, customerId: session.club.customerId, kind: "coupon_redeemed", couponId: d.couponId, saleId, sessionId: session._id, delta: d.amountCents, key: `redeemed:${d.couponId}` })
        }
    }
    if (!session.club?.customerId || !moduleOn(t)) return
    const s = settingsOf(t)
    const customerId = session.club.customerId
    const net = Math.max(0, session.paidCents || 0) // lo cobrado sin propina (las devoluciones previas ya lo bajaron)
    const gate = await Sale.findOneAndUpdate(
        { _id: saleId, $or: [{ club: null }, { "club.processed": { $ne: true } }] },
        { $set: { club: { customerId, processed: true, stampCounted: false, pointsEarned: 0, earnPerUnitCenti: s.points?.enabled ? s.points.earnPerUnitCenti : 0, minSpendCents: s.stamps?.minSpendCents || 0 } } },
        { returnDocument: "after" }
    ).lean()
    if (!gate) return // ya procesada
    const member = await Customer.findOne({ _id: customerId, status: "active", "club.joined": true }).select("_id").lean()
    if (!member) return

    let stampCounted = false
    let pointsEarned = 0
    const tz = (await Branch.findById(session.branchId).select("timezone").lean())?.timezone || (await clubTimezone())
    if (s.stamps?.enabled && net >= (s.stamps.minSpendCents || 0) && net > 0) {
        const today = dayIn(tz)
        // Una visita por día: la condición lastStampDay ≠ hoy va en la misma operación
        const st = await Customer.findOneAndUpdate(
            { _id: customerId, "club.joined": true, lastStampDay: { $ne: today } },
            { $inc: { stamps: 1 }, $set: { lastStampDay: today } },
            { returnDocument: "after" }
        ).lean()
        if (st) {
            stampCounted = true
            await ledger({ tenantId: t._id, customerId, kind: "stamp", delta: 1, saleId, sessionId: session._id, branchId: session.branchId, key: `stamp:${saleId}` })
            // Llegó a la meta: premio y vuelve a empezar (puede juntar otros)
            for (let i = 0; i < 3; i++) {
                const won = await Customer.findOneAndUpdate(
                    { _id: customerId, stamps: { $gte: s.stamps.target } },
                    { $inc: { stamps: -s.stamps.target, stampsCycle: 1 } },
                    { returnDocument: "after" }
                ).lean()
                if (!won) break
                const coupon = await issueCoupon({
                    tenant: t, customerId, source: "stamps", key: `stamps:${customerId}:${won.stampsCycle}`, reward: s.stamps.reward,
                    validDays: s.stamps.rewardValidDays ?? null, tz,
                })
                await ledger({ tenantId: t._id, customerId, kind: "stamp_reward", delta: -s.stamps.target, couponId: coupon?._id ?? null, saleId, key: `reward:${customerId}:${won.stampsCycle}` })
                if (coupon) mailCoupon(t, customerId, coupon)
            }
        }
    }
    if (s.points?.enabled && net > 0) {
        pointsEarned = Math.floor((net * s.points.earnPerUnitCenti) / 10_000)
        if (pointsEarned > 0) {
            await Customer.updateOne({ _id: customerId }, { $inc: { points: pointsEarned } })
            await ledger({ tenantId: t._id, customerId, kind: "points_earn", delta: pointsEarned, saleId, sessionId: session._id, branchId: session.branchId, key: `earn:${saleId}` })
        }
    }
    await Customer.updateOne({ _id: customerId }, { $inc: { visits: 1, lifetimeSpendCents: net }, $set: { lastVisitAt: new Date() } })
    await Sale.updateOne({ _id: saleId }, { $set: { "club.stampCounted": stampCounted, "club.pointsEarned": pointsEarned } })
}

// Devolución DESPUÉS de cerrar: recalcula puntos con lo que quedó cobrado y, si
// la venta bajó del mínimo, saca el sello. Recalcular (y no restar) la hace
// idempotente: aplicar dos veces da lo mismo, y una devolución que falla después
// (Stripe) vuelve a dejar los puntos como estaban.
async function onSaleRefund(sessionId) {
    const sale = await Sale.findOne({ sessionId, "club.processed": true }).select("_id tenantId paidCents refundedCents club").lean()
    if (!sale?.club?.customerId) return
    const customerId = sale.club.customerId
    const net = Math.max(0, (sale.paidCents || 0) - (sale.refundedCents || 0))
    const target = sale.club.earnPerUnitCenti ? Math.floor((net * sale.club.earnPerUnitCenti) / 10_000) : 0
    const prev = sale.club.pointsEarned || 0
    if (target !== prev) {
        const r = await Sale.updateOne({ _id: sale._id, "club.pointsEarned": prev }, { $set: { "club.pointsEarned": target } })
        if (r.modifiedCount ?? r.matchedCount) {
            await Customer.updateOne({ _id: customerId }, { $inc: { points: target - prev } })
            await ledger({ tenantId: sale.tenantId, customerId, kind: "points_adjust", delta: target - prev, saleId: sale._id, note: "devolución" })
        }
    }
    if (sale.club.stampCounted && net < (sale.club.minSpendCents || 0)) {
        const r = await Sale.updateOne({ _id: sale._id, "club.stampCounted": true }, { $set: { "club.stampCounted": false } })
        if (r.modifiedCount ?? r.matchedCount) {
            const dec = await Customer.updateOne({ _id: customerId, stamps: { $gt: 0 } }, { $inc: { stamps: -1 } })
            let note = "devolución: sello descontado"
            if (!(dec.modifiedCount ?? dec.matchedCount)) {
                // Ese sello completó una tarjeta: si el premio no se usó, se anula
                const revoked = await Coupon.findOneAndUpdate(
                    { customerId, source: "stamps", status: "active" },
                    { $set: { status: "revoked", revokedReason: "devolución de la visita que lo completó" } },
                    { sort: { createdAt: -1 }, returnDocument: "after" }
                ).lean()
                note = revoked ? "devolución: premio de sellos anulado" : "devolución: el premio ya se había usado"
            }
            await ledger({ tenantId: sale.tenantId, customerId, kind: "stamp_revert", delta: -1, saleId: sale._id, note })
        }
    }
}

// ═════════════════════════════════════════════════════════════════════════════
//  DUEÑO — /admin/loyalty (configuración, clientes y control de abusos)
// ═════════════════════════════════════════════════════════════════════════════
const ownerClub = (req, res, next) =>
    (req.restaurant.modules || []).includes(MODULE) ? next() : res.status(403).json({ code: "MODULE_REQUIRED", module: MODULE })

const nullableCents = z.number().int().min(1).max(100_000_00).nullable()
const rewardIn = z.strictObject({
    type: z.enum(["percent", "fixed", "item"]),
    percent: z.number().int().min(1).max(100).default(10),
    capCents: nullableCents.default(null),
    fixedCents: z.number().int().min(1).max(100_000_00).default(500),
    menuItemId: z.string().regex(OBJECT_ID).nullable().default(null),
}).refine((r) => r.type !== "item" || !!r.menuItemId, "Elegí el producto")
const mailRewardIn = rewardIn.refine((r) => r.type !== "item", "Los cupones por mail son % o monto fijo")
const minSpend = z.number().int().min(0).max(100_000_00).default(0)
const settingsIn = z.strictObject({
    clubName: z.string().trim().max(60).refine((v) => !/[\u0000-\u001F\u007F<>]/.test(v), "Nombre").default(""),
    stamps: z.strictObject({
        enabled: z.boolean(),
        target: z.number().int().min(2).max(50),
        minSpendCents: minSpend,
        reward: rewardIn,
        rewardValidDays: z.number().int().min(1).max(730).nullable().default(null),
        stampsExpireDays: z.number().int().min(30).max(1095).nullable().default(null),
    }),
    points: z.strictObject({
        enabled: z.boolean(),
        earnPerUnitCenti: z.number().int().min(1).max(10_000),
        pointValueMilli: z.number().int().min(1).max(100_000),
        minRedeemPoints: z.number().int().min(1).max(1_000_000),
        maxDiscountPercent: z.number().int().min(1).max(100),
        maxDiscountCents: nullableCents.default(null),
        expireDays: z.number().int().min(30).max(1095).nullable().default(null),
    }),
    coupons: z.strictObject({
        welcome: z.strictObject({ enabled: z.boolean(), reward: mailRewardIn, minSpendCents: minSpend, validDays: z.number().int().min(1).max(365) }),
        birthday: z.strictObject({ enabled: z.boolean(), reward: mailRewardIn, minSpendCents: minSpend, validDays: z.number().int().min(1).max(60), daysBefore: z.number().int().min(0).max(30) }),
        winback: z.strictObject({ enabled: z.boolean(), reward: mailRewardIn, minSpendCents: minSpend, afterDays: z.number().int().min(14).max(730), cooldownDays: z.number().int().min(30).max(730) }),
    }),
})

function settingsOutAdmin(t) {
    const s = settingsOf(t)
    const r = (x) => ({ type: x?.type ?? "percent", percent: x?.percent ?? 10, capCents: x?.capCents ?? null, fixedCents: x?.fixedCents ?? 500, menuItemId: x?.menuItemId ? String(x.menuItemId) : null, itemName: x?.itemName || "" })
    const m = (x, extra) => ({ enabled: !!x?.enabled, reward: r(x?.reward), minSpendCents: x?.minSpendCents ?? 0, ...extra })
    return {
        clubName: s.clubName || "", defaultName: `Club ${t.name}`,
        stamps: { enabled: !!s.stamps?.enabled, target: s.stamps?.target ?? 10, minSpendCents: s.stamps?.minSpendCents ?? 0, reward: r(s.stamps?.reward), rewardValidDays: s.stamps?.rewardValidDays ?? null, stampsExpireDays: s.stamps?.stampsExpireDays ?? null },
        points: {
            enabled: !!s.points?.enabled, earnPerUnitCenti: s.points?.earnPerUnitCenti ?? 100, pointValueMilli: s.points?.pointValueMilli ?? 10,
            minRedeemPoints: s.points?.minRedeemPoints ?? 100, maxDiscountPercent: s.points?.maxDiscountPercent ?? 20, maxDiscountCents: s.points?.maxDiscountCents ?? null, expireDays: s.points?.expireDays ?? null,
        },
        coupons: {
            welcome: m(s.coupons?.welcome, { validDays: s.coupons?.welcome?.validDays ?? 30 }),
            birthday: m(s.coupons?.birthday, { validDays: s.coupons?.birthday?.validDays ?? 14, daysBefore: s.coupons?.birthday?.daysBefore ?? 3 }),
            winback: m(s.coupons?.winback, { afterDays: s.coupons?.winback?.afterDays ?? 60, cooldownDays: s.coupons?.winback?.cooldownDays ?? 90, validDays: WINBACK_VALID_DAYS }),
        },
        updatedAt: s.updatedAt ?? null,
    }
}

loyaltyRouter.get("/admin/loyalty", ...ownerGuards, async (req, res) => {
    res.set("Cache-Control", "no-store")
    try {
        const available = (req.restaurant.modules || []).includes(MODULE)
        if (!available) return res.status(200).json({ available: false })
        const t = await Tenant.findOne({ _id: req.tenant.tenantId }).select("name loyalty").lean()
        const since = new Date(Date.now() - 30 * 86_400_000)
        const [members, marketing, activeCoupons, redeemed, discount, points] = await Promise.all([
            Customer.countDocuments({ status: "active", "club.joined": true }),
            Customer.countDocuments({ status: "active", "club.joined": true, "marketing.status": "confirmed" }),
            Coupon.countDocuments({ tenantId: t._id, status: "active" }),
            Coupon.countDocuments({ tenantId: t._id, status: "redeemed", "redeemed.at": { $gte: since } }),
            Sale.aggregate([{ $match: { tenantId: t._id, closedAt: { $gte: since }, discountCents: { $gt: 0 } } }, { $group: { _id: null, cents: { $sum: "$discountCents" } } }]),
            Customer.aggregate([{ $match: { status: "active", "club.joined": true, points: { $gt: 0 } } }, { $group: { _id: null, points: { $sum: "$points" } } }]),
        ])
        const outstanding = points[0]?.points || 0
        return res.status(200).json({
            available: true, currency: serverCurrency(), settings: settingsOutAdmin(t),
            stats: {
                members, marketing, activeCoupons, redeemed30d: redeemed, discount30dCents: discount[0]?.cents || 0,
                pointsOutstanding: outstanding,
                // Lo que valen hoy todos los puntos sin usar (plata que el dueño "debe")
                pointsLiabilityCents: Math.floor((outstanding * (t.loyalty?.points?.pointValueMilli ?? 10)) / 10),
            },
        })
    } catch (error) {
        return fail(res, "Admin loyalty", error)
    }
})

loyaltyRouter.put("/admin/loyalty", ...ownerGuards, ownerClub, ownerSign("fidelizacion"), async (req, res) => {
    const parsed = settingsIn.safeParse(req.body)
    if (!parsed.success) {
        return res.status(400).json({ code: "VALIDATION_ERROR", fields: parsed.error.issues.slice(0, 10).map((i) => ({ path: i.path.join("."), message: i.message })) })
    }
    const data = parsed.data
    try {
        const tenantId = req.tenant.tenantId
        // Premio de producto: tiene que ser un plato de ESTA carta (se guarda la foto del nombre)
        const fixReward = async (r) => {
            if (r.type !== "item") return { ...r, menuItemId: null, itemName: "" }
            const item = await MenuItem.findOne({ _id: r.menuItemId, tenantId }).select("names").lean()
            if (!item) return null
            const name = Object.values(item.names || {}).find((v) => typeof v === "string" && v.trim()) || "Producto"
            return { ...r, itemName: String(name).slice(0, 80) }
        }
        const stampsReward = await fixReward(data.stamps.reward)
        if (!stampsReward) return res.status(400).json({ code: "INVALID_ITEMS" })
        const loyalty = {
            clubName: data.clubName,
            stamps: { ...data.stamps, reward: stampsReward },
            points: data.points,
            coupons: {
                welcome: { ...data.coupons.welcome, reward: { ...data.coupons.welcome.reward, menuItemId: null, itemName: "" } },
                birthday: { ...data.coupons.birthday, reward: { ...data.coupons.birthday.reward, menuItemId: null, itemName: "" } },
                winback: { ...data.coupons.winback, reward: { ...data.coupons.winback.reward, menuItemId: null, itemName: "" } },
            },
            updatedAt: new Date(),
        }
        const t = await Tenant.findOneAndUpdate({ _id: tenantId }, { $set: { loyalty } }, { returnDocument: "after", runValidators: true }).select("name loyalty").lean()
        if (!t) return res.status(404).json({ code: "NOT_FOUND" })
        forgetTenant()
        await audit(req, "fidelizacion", "ok", "configuración del club")
        return res.status(200).json({ settings: settingsOutAdmin(t) })
    } catch (error) {
        if (error?.name === "ValidationError") return bad(res)
        return fail(res, "Admin loyalty save", error)
    }
})

// Clientes del club (lo mínimo para el dueño). Búsqueda escapada: un regex del usuario no cuelga el server.
const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
loyaltyRouter.get("/admin/loyalty/customers", ...ownerGuards, ownerClub, async (req, res) => {
    res.set("Cache-Control", "no-store")
    const q = typeof req.query.q === "string" ? req.query.q.trim().slice(0, 60) : ""
    const page = Math.min(200, Math.max(1, Number.parseInt(String(req.query.page || "1"), 10) || 1))
    const PER = 25
    try {
        const filter = { status: "active", "club.joined": true }
        if (q) {
            const rx = new RegExp(escapeRegex(q), "i")
            filter.$or = [{ firstName: rx }, { lastName: rx }, { email: rx }, { phone: rx }]
        }
        const [total, list] = await Promise.all([
            Customer.countDocuments(filter),
            Customer.find(filter).select("firstName lastName email phone stamps points visits lastVisitAt club.joinedAt marketing.status")
                .sort({ lastVisitAt: -1, _id: -1 }).skip((page - 1) * PER).limit(PER).lean(),
        ])
        return res.status(200).json({
            total, page, pages: Math.max(1, Math.ceil(total / PER)),
            list: list.map((c) => ({
                id: String(c._id), name: `${c.firstName || ""} ${c.lastName || ""}`.trim() || "—", email: c.email, phone: c.phone || "",
                stamps: c.stamps || 0, points: c.points || 0, visits: c.visits || 0, lastVisitAt: c.lastVisitAt ?? null,
                joinedAt: c.club?.joinedAt ?? null, marketing: c.marketing?.status || "none",
            })),
        })
    } catch (error) {
        return fail(res, "Admin loyalty customers", error)
    }
})

// Control de abusos: cuántas mesas vinculó cada empleado y si repite siempre el mismo cliente
loyaltyRouter.get("/admin/loyalty/staff-links", ...ownerGuards, ownerClub, async (req, res) => {
    res.set("Cache-Control", "no-store")
    const days = Math.min(90, Math.max(1, Number.parseInt(String(req.query.days || "30"), 10) || 30))
    try {
        const since = new Date(Date.now() - days * 86_400_000)
        const rows = await LoyaltyLedger.aggregate([
            { $match: { tenantId: new mongoose.Types.ObjectId(req.tenant.tenantId), kind: "link", at: { $gte: since } } },
            { $group: { _id: { emp: "$by.id", customer: "$customerId" }, name: { $last: "$by.name" }, n: { $sum: 1 } } },
            { $group: { _id: "$_id.emp", name: { $last: "$name" }, links: { $sum: "$n" }, customers: { $sum: 1 }, topRepeat: { $max: "$n" } } },
            { $sort: { links: -1 } },
            { $limit: 100 },
        ])
        return res.status(200).json({
            days,
            list: rows.map((r) => ({ employeeId: r._id ? String(r._id) : null, name: r.name || "—", links: r.links, customers: r.customers, topRepeat: r.topRepeat })),
        })
    } catch (error) {
        return fail(res, "Admin loyalty staff links", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Borrar la cuenta (lo llama authRouter después de confirmar la contraseña)
// ═════════════════════════════════════════════════════════════════════════════
// Saca todos los datos personales de la ficha y anula cupones y QR. Quedan solo
// datos sin identificar: la huella del teléfono y las marcas de cupones ya dados
// (para que una cuenta nueva no cobre otra vez la bienvenida o el cumpleaños) y
// el registro de movimientos (sin datos personales). Idempotente.
async function forgetCustomer(uid) {
    const c = await Customer.findOne({ uid }).select("_id status club points").lean()
    if (!c) return { ok: true }
    if (await Coupon.exists({ customerId: c._id, status: "reserved" })) return { ok: false, code: "COUPON_IN_USE" }
    await Coupon.updateMany({ customerId: c._id, status: "active" }, { $set: { status: "revoked", revokedReason: "cuenta borrada" } })
    await ClubToken.deleteMany({ customerId: c._id })
    await Customer.updateOne({ _id: c._id }, {
        $set: {
            status: "deleted", deletedAt: new Date(), email: `borrado-${c._id}@invalid.local`,
            firstName: "", lastName: "", phone: null, birthday: null, birthdaySetAt: null,
            "club.joined": false, "club.termsIp": null, stamps: 0, points: 0, lastStampDay: null,
            "marketing.status": "unsubscribed", "marketing.unsubscribedAt": new Date(), "marketing.confirmIp": null,
        },
    })
    const t = await loadTenant()
    if (t && c.status !== "deleted") await ledger({ tenantId: t._id, customerId: c._id, kind: "left", delta: -(c.points || 0), note: "cuenta borrada" })
    return { ok: true }
}

module.exports = loyaltyRouter
module.exports.forgetCustomer = forgetCustomer
module.exports.onSessionClosed = onSessionClosed
module.exports.onSaleRefund = onSaleRefund
module.exports.discountOut = discountOut
// Para loyaltyJobs
module.exports.internals = { loadTenant, moduleOn, settingsOf, issueCoupon, mailCoupon, clubTimezone, dayIn, ledger, WINBACK_VALID_DAYS }