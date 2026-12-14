// ─────────────────────────────────────────────────────────────────────────────
// Cobro de los pedidos online con Stripe — UI PROPIA (Payment Element) y
// CAPTURA MANUAL.
//
//   1. Checkout: el servidor calcula el total (carrito, envío y club), crea el
//      pedido ("draft") y un PaymentIntent por ESE importe con capture_method
//      "manual" y los métodos de pago activos en el panel de Stripe (tarjeta,
//      Apple Pay, Google Pay…; Stripe solo ofrece los que permiten captura
//      manual). Devuelve el client_secret: el front confirma con el Payment
//      Element dentro de la página (los datos de la tarjeta nunca pasan por acá).
//   2. Stripe AUTORIZA el importe (queda reservado, no se cobra). Webhook firmado
//      (o la consulta de la pantalla de estado) → el servidor le pide a Stripe el
//      PaymentIntent, comprueba "requires_capture", importe y moneda, y recién
//      ahí el pedido pasa a "pending" (le suena a la caja).
//   3. Caja acepta → se CAPTURA. Caja rechaza, o nadie responde en el plazo del
//      local → se CANCELA la autorización. Un borrador sin pagar en 30 min se
//      cancela solo (y vuelve el descuento del club).
//
//   Webhook propio (/stripe/webhook-online, STRIPE_WEBHOOK_SECRET_ONLINE) y
//   metadata kind "online": los eventos de las mesas (stripeRouter) y los de
//   acá no se mezclan. Las devoluciones de un pedido ya cobrado se hacen desde
//   caja con lo que ya existe (el cobro queda en Payment como uno de mesa).
//
//   Seguridad: Turnstile + límites por IP y por email (frena pruebas de tarjetas
//   robadas), zod estricto, total máximo por pedido, claves de idempotencia en
//   cada llamada a Stripe, eventos procesados una sola vez y errores genéricos.
//   El client_secret no se guarda en la base: se le pide a Stripe si hace falta.
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const crypto = require("crypto")
const mongoose = require("mongoose")
const { z } = require("zod")
const { rateLimit } = require("express-rate-limit")
const Stripe = require("stripe")
const stripeRouterOnline = express.Router()

const Customer = require("../models/CustomerSchema")
const Coupon = require("../models/CouponSchema")
const LoyaltyLedger = require("../models/LoyaltyLedgerSchema")
const StripeEvent = require("../models/StripeEventSchema")
const { OnlineOrder, LIMITS } = require("../models/OnlineOrderSchema")
const { serverCurrency } = require("../models/TenantSchema")
const { clientKey } = require("../middleware/rateLimitMiddleware")
const online = require("./onlineRouter").internals

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const OBJECT_ID = /^[a-f0-9]{24}$/i
const EMAIL = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[^\s@<>()[\]\\,;:"]{2,}$/
const PHONE = /^\+?[0-9 ()-]{6,30}$/
const DRAFT_MINUTES = 30      // un pago sin terminar en este tiempo se cancela
const DRAFT_KEEP_MS = 2 * 24 * 60 * 60 * 1000
const SYNC_EVERY_MS = 5000
const MIN_CHARGE = { EUR: 50, CHF: 50 }
const CODE_CHARS = "ACDEFHJKLMNPRTUVWXY34679" // sin letras que se confunden (0/O, 1/I, 5/S…)
const EVENT_KEEP_DAYS = 90

// ─── Stripe ───────────────────────────────────────────────────────────────────
let client = null
const secretKey = () => String(process.env.STRIPE_SECRET_KEY || "").trim()
const keyLive = () => /^(sk|rk)_live_/.test(secretKey())
function stripe() {
    if (client) return client
    if (!/^(sk|rk)_(test|live)_[A-Za-z0-9]+$/.test(secretKey())) return null
    client = Stripe(secretKey(), { maxNetworkRetries: 2, timeout: 15000, appInfo: { name: "DeepDev Restaurant · Online" } })
    return client
}
const stripeEnabled = () => !!stripe()
const frontUrl = () => String(process.env.FRONT_END || "").trim().replace(/^(["'])(.*)\1$/, "$2").replace(/\/+$/, "")
const esProduccion = process.env.NODE_ENV === "production"

const bad = (res) => res.status(400).json({ code: "VALIDATION_ERROR" })
const fail = (res, label, error) => {
    console.error(`${label} 🔴`, error?.type || "", error?.code || "", error?.message || "")
    if (!res.headersSent) res.status(500).json({ code: "INTERNAL_ERROR" })
}
const noCtrl = (v) => !/[\u0000-\u001F\u007F]/.test(v)
const text = (max, min = 0) => z.string().trim().min(min).max(max).refine(noCtrl)
const randomCode = () => Array.from(crypto.randomBytes(4), (b) => CODE_CHARS[b % CODE_CHARS.length]).join("")

// ─── Turnstile (anti-bot): mismo criterio que el registro ────────────────────
async function verifyTurnstile(token) {
    const secret = String(process.env.TURNSTILE_SECRET || "").trim()
    if (!secret) {
        if (esProduccion) { console.error("TURNSTILE_SECRET sin configurar: checkout online rechazado 🔴"); return false }
        return true
    }
    if (typeof token !== "string" || token.length < 10 || token.length > 2048) return false
    try {
        const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
            method: "POST", body: new URLSearchParams({ secret, response: token }), signal: AbortSignal.timeout(8000),
        })
        const data = await r.json().catch(() => ({}))
        return data?.success === true
    } catch (error) {
        console.error("Turnstile no respondió 🔴", error?.name)
        return false
    }
}

const checkoutLimiter = rateLimit({ windowMs: 10 * 60_000, limit: 12, standardHeaders: "draft-8", legacyHeaders: false, keyGenerator: clientKey, message: { code: "TOO_MANY_REQUESTS" } })

// ═════════════════════════════════════════════════════════════════════════════
//  POST /online/checkout — crea el pedido y la sesión de pago
// ═════════════════════════════════════════════════════════════════════════════
const checkoutSchema = z.strictObject({
    clientOpId: z.string().regex(UUID),
    branchId: z.string().regex(OBJECT_ID),
    channel: z.enum(["retiro", "delivery"]),
    cart: online.cartSchema,
    customer: z.strictObject({
        name: text(LIMITS.name, 2),
        email: z.string().trim().toLowerCase().max(LIMITS.email).regex(EMAIL),
        phone: z.string().trim().regex(PHONE),
    }),
    delivery: z.strictObject({
        street: text(LIMITS.street, 3), floor: text(40).optional().default(""),
        city: text(LIMITS.city, 2), postalCode: text(LIMITS.postal).optional().default(""), notes: text(LIMITS.note).optional().default(""),
    }).nullable().optional(),
    notes: text(LIMITS.note).optional().default(""),
    // Ubicación del móvil (solo para envíos con zona): la valida y compara el servidor
    location: online.locationSchema.optional(),
    discount: z.discriminatedUnion("kind", [
        z.strictObject({ kind: z.literal("points") }),
        z.strictObject({ kind: z.literal("coupon"), couponId: z.string().regex(OBJECT_ID) }),
    ]).nullable().optional(),
    acceptTerms: z.literal(true),
    turnstileToken: z.string().max(2048).optional(),
}).refine((v) => (v.channel === "delivery") === !!v.delivery, "La dirección va solo con envío")

stripeRouterOnline.post("/online/checkout", checkoutLimiter, online.needsOnline, online.optionalCustomer, async (req, res) => {
    if (!stripeEnabled()) return res.status(503).json({ code: "STRIPE_DISABLED" })
    // Stripe exige URLs absolutas para volver: sin FRONT_END válido ni se intenta (y queda claro en el log)
    if (!/^https?:\/\/[^\s/]+/.test(frontUrl())) { console.error("FRONT_END vacío o inválido: el checkout online no puede armar las URLs de vuelta 🔴"); return res.status(503).json({ code: "STRIPE_DISABLED" }) }
    if (!["EUR", "CHF", "ARS"].includes(serverCurrency())) { console.error("CURRENCY vacía o no soportada: checkout online apagado 🔴"); return res.status(503).json({ code: "STRIPE_DISABLED" }) }
    const parsed = checkoutSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    const d = parsed.data
    const tenant = req.tenantDoc
    const currency = serverCurrency()
    try {
        // Reintento de la misma compra (se cortó la conexión): mismo pedido, mismo link de pago
        const same = await OnlineOrder.findOne({ tenantId: tenant._id, clientOpId: d.clientOpId }).lean()
        if (same) {
            if (same.customer.email !== d.customer.email || String(same.branchId) !== d.branchId) return res.status(409).json({ code: "DUPLICATE_OPERATION" })
            const clientSecret = same.status === "draft" ? await secretOf(same) : null
            return res.status(200).json({ orderId: String(same._id), token: online.statusToken(same._id), clientSecret, duplicate: true })
        }
        if (!(await verifyTurnstile(d.turnstileToken))) return res.status(400).json({ code: "CAPTCHA_FAILED" })

        const ctx = await online.quoteContext(tenant, d)
        if (ctx.error) return res.status(ctx.error.status).json(ctx.error.body)
        if (ctx.priced.problems.length) return res.status(409).json({ code: "CART_PROBLEMS", problems: ctx.priced.problems })
        if (!ctx.state.open) return res.status(409).json({ code: "ORDERING_CLOSED", ordering: ctx.state })
        if (ctx.busy) return res.status(409).json({ code: "ORDERING_BUSY" })
        const gross = ctx.priced.subtotal
        if (gross + ctx.fee < ctx.cfg.minOrderCents) return res.status(409).json({ code: "MIN_ORDER", minOrderCents: ctx.cfg.minOrderCents })
        // Zona de envío: fuera del radio, sin ubicación o muy imprecisa (si el dueño no lo permite)
        if (ctx.delivery && !ctx.delivery.allowed) {
            return res.status(409).json({ code: ctx.delivery.reason || "OUT_OF_RANGE", radiusKm: ctx.delivery.radiusKm, distanceKm: ctx.delivery.distanceKm })
        }

        // Muchos pedidos sin pagar o sin responder con el mismo mail: alguien probando tarjetas
        const recent = await OnlineOrder.countDocuments({ tenantId: tenant._id, "customer.email": d.customer.email, status: { $in: ["draft", "pending"] }, createdAt: { $gt: new Date(Date.now() - 30 * 60_000) } })
        if (recent >= 3) return res.status(429).json({ code: "TOO_MANY_ORDERS" })

        // Club: solo socios con sesión (cliente y socio salen del token, nunca del body)
        const club = await online.clubFor(req, tenant, gross, ctx.priced.lines)
        const member = club?.status === "member" ? club : null
        let discount = null
        if (d.discount) {
            if (!member) return res.status(403).json({ code: "CLUB_REQUIRED" })
            if (d.discount.kind === "points") {
                if (!member.pointsDiscount) return res.status(409).json({ code: "POINTS_BELOW_MIN" })
                discount = { kind: "points", points: member.pointsDiscount.points, amountCents: member.pointsDiscount.amountCents, label: `Puntos · ${member.pointsDiscount.points}` }
            } else {
                const c = member.coupons.find((x) => x.id === d.discount.couponId)
                if (!c) return res.status(404).json({ code: "NOT_FOUND" })
                if (c.problem) return res.status(409).json({ code: c.problem, minSpendCents: c.minSpendCents, itemName: c.itemName })
                if (!c.amountCents) return res.status(409).json({ code: "DISCOUNT_ZERO" })
                discount = { kind: "coupon", couponId: new mongoose.Types.ObjectId(c.id), amountCents: c.amountCents, label: `Cupón · ${c.label}` }
            }
        }
        const discountCents = Math.min(discount?.amountCents || 0, gross)
        const total = gross + ctx.fee - discountCents
        if (total > online.MAX_ONLINE_CENTS) return res.status(409).json({ code: "ORDER_TOO_LARGE", maxCents: online.MAX_ONLINE_CENTS })
        if (total < (MIN_CHARGE[currency] || 1)) return res.status(409).json({ code: "AMOUNT_TOO_SMALL" })

        // 1) El pedido queda guardado ANTES de hablar con Stripe
        let order
        try {
            order = await OnlineOrder.create({
                tenantId: tenant._id, branchId: ctx.branch._id, code: randomCode(), channel: d.channel, status: "draft", clientOpId: d.clientOpId,
                customer: {
                    name: d.customer.name, email: d.customer.email, phone: d.customer.phone,
                    uid: req.user?.uid || null, customerId: member?.customerId || null, clubMember: !!member,
                },
                delivery: d.channel === "delivery" ? { ...d.delivery, geo: ctx.delivery ? (ctx.delivery.geo || { verified: false }) : null } : null, notes: d.notes,
                cart: d.cart, lines: ctx.priced.lines, currency,
                subtotalCents: gross, deliveryFeeCents: ctx.fee, discountCents, totalCents: total,
                discount: discount ? { kind: discount.kind, couponId: discount.couponId || null, points: discount.points || 0, label: discount.label, released: false } : null,
                timeoutMin: ctx.cfg.acceptTimeoutMin, expireAt: new Date(Date.now() + DRAFT_KEEP_MS),
                events: [{ type: "created", at: new Date(), note: `${d.channel} · ${total}${req.user?.uid ? " · con cuenta" : ""}` }],
            })
        } catch (error) {
            if (error?.code === 11000) return res.status(409).json({ code: "DUPLICATE_OPERATION" })
            throw error
        }

        // 2) Reserva del descuento (atómico: dos pedidos a la vez → uno solo lo consigue)
        if (discount) {
            const ok = await reserveDiscount(order, member.customerId, discount)
            if (!ok) {
                await OnlineOrder.updateOne({ _id: order._id }, { $set: { status: "cancelled", "discount.released": true } })
                return res.status(409).json({ code: discount.kind === "points" ? "POINTS_CHANGED" : "COUPON_NOT_ACTIVE" })
            }
        }

        // 3) PaymentIntent con el importe del servidor y captura manual (la UI es propia: Payment Element)
        const token = online.statusToken(order._id)
        const meta = { kind: "online", orderId: String(order._id), tenantId: String(tenant._id), branchId: String(ctx.branch._id) }
        let pi
        try {
            pi = await stripe().paymentIntents.create({
                amount: total, currency: currency.toLowerCase(), capture_method: "manual",
                automatic_payment_methods: { enabled: true },
                // Link (la casilla "guardar mis datos") se apaga en el Dashboard de Stripe: el PaymentIntent
                // tiene que ofrecer los mismos métodos que el formulario del front, que ya no lo excluye
                receipt_email: d.customer.email,
                description: `Pedido online #${order.code} · ${ctx.branch.name}`.slice(0, 200),
                metadata: meta,
            }, { idempotencyKey: `online-pi-${order._id}` })
        } catch (error) {
            await OnlineOrder.updateOne({ _id: order._id, status: "draft" }, { $set: { status: "cancelled", "stripe.lastError": String(error?.code || "stripe").slice(0, 60) } })
            await online.releaseDiscount(await OnlineOrder.findById(order._id).lean())
            // El motivo de Stripe (sin secretos): qué parámetro rechazó y por qué
            console.error("Stripe pago online 🔴", error?.type || "", error?.code || "", error?.param || "", String(error?.message || "").slice(0, 300))
            return res.status(502).json({ code: "STRIPE_ERROR" })
        }
        if (typeof pi.client_secret !== "string" || pi.amount !== total || pi.capture_method !== "manual") {
            await stripe().paymentIntents.cancel(pi.id).catch(() => {})
            await OnlineOrder.updateOne({ _id: order._id, status: "draft" }, { $set: { status: "cancelled" } })
            await online.releaseDiscount(await OnlineOrder.findById(order._id).lean())
            return res.status(502).json({ code: "STRIPE_ERROR" })
        }
        await OnlineOrder.updateOne({ _id: order._id }, { $set: { "stripe.paymentIntentId": pi.id, "stripe.livemode": !!pi.livemode } })
        console.info(`Pedido online · pago iniciado · #${order.code} · ${total} · ${d.channel}`)
        return res.status(201).json({ orderId: String(order._id), token, clientSecret: pi.client_secret, amountCents: total, currency })
    } catch (error) {
        return fail(res, "Online checkout", error)
    }
})

async function reserveDiscount(order, customerId, discount) {
    const now = new Date()
    if (discount.kind === "coupon") {
        const r = await Coupon.findOneAndUpdate(
            { _id: discount.couponId, tenantId: order.tenantId, customerId, status: "active", channel: { $in: ["online", "ambos"] }, validFrom: { $lte: now }, $or: [{ expiresAt: null }, { expiresAt: { $gt: now } }] },
            { $set: { status: "reserved", reserved: { sessionId: order._id, branchId: order.branchId, at: now, by: { id: null, name: "Pedido online" } } } },
            { returnDocument: "after" }
        ).lean()
        if (!r) return false
        await LoyaltyLedger.create({ tenantId: order.tenantId, customerId, kind: "coupon_applied", couponId: discount.couponId, sessionId: order._id, branchId: order.branchId, delta: discount.amountCents, note: `pedido online #${order.code}`, key: `online-coupon:${order._id}` }).catch(() => {})
        return true
    }
    const took = await Customer.updateOne({ _id: customerId, "club.joined": true, points: { $gte: discount.points } }, { $inc: { points: -discount.points } })
    if (!(took.modifiedCount ?? took.matchedCount)) return false
    await LoyaltyLedger.create({ tenantId: order.tenantId, customerId, kind: "points_redeem", delta: -discount.points, sessionId: order._id, branchId: order.branchId, note: `pedido online #${order.code}`, key: `online-points:${order._id}` }).catch(() => {})
    return true
}

// ═════════════════════════════════════════════════════════════════════════════
//  Estado del PaymentIntent → estado del pedido (webhook, consultas y barrido)
// ═════════════════════════════════════════════════════════════════════════════
// El client_secret se le pide a Stripe (no se guarda): reintento del mismo pago
async function secretOf(order) {
    if (!order.stripe?.paymentIntentId) return null
    try {
        const pi = await stripe().paymentIntents.retrieve(order.stripe.paymentIntentId)
        return ["requires_payment_method", "requires_confirmation", "requires_action"].includes(pi.status) ? pi.client_secret : null
    } catch { return null }
}

// pi = PaymentIntent pedido A STRIPE (nunca el que manda un navegador)
async function handleIntent(pi, source) {
    if (pi?.metadata?.kind !== "online" || !OBJECT_ID.test(pi.metadata?.orderId || "")) return { ignored: "no es un pedido online" }
    const order = await OnlineOrder.findOne({ _id: pi.metadata.orderId, "stripe.paymentIntentId": pi.id }).lean()
    if (!order) return { ignored: "pedido desconocido" }
    if (pi.metadata.tenantId !== String(order.tenantId)) {
        await online.addEvent(order._id, "mismatch", `metadata distinta (${source})`)
        return { ignored: "metadata distinta" }
    }
    await OnlineOrder.updateOne({ _id: order._id }, { $set: { "stripe.syncedAt": new Date() } })
    // Autorizado: requires_capture por EXACTAMENTE el total del servidor y en su moneda
    if (pi.status === "requires_capture") {
        if (pi.amount_capturable !== order.totalCents || String(pi.currency).toUpperCase() !== order.currency) {
            await toReview(order, pi.id, `importe autorizado distinto: ${pi.amount_capturable} ${pi.currency}`)
            return { review: true }
        }
        const now = new Date()
        const claimed = await OnlineOrder.findOneAndUpdate(
            { _id: order._id, status: "draft" },
            { $set: { status: "pending", acceptBy: new Date(now.getTime() + (order.timeoutMin || 10) * 60_000), expireAt: null, "stripe.authorizedAt": now, "stripe.livemode": !!pi.livemode } },
            { returnDocument: "after" }
        ).lean()
        if (!claimed) {
            // El pedido se canceló mientras el cliente pagaba (venció el borrador): se libera la tarjeta
            const cur = await OnlineOrder.findById(order._id).select("status").lean()
            if (cur?.status === "cancelled") {
                await stripe().paymentIntents.cancel(pi.id, { cancellation_reason: "abandoned" }, { idempotencyKey: `online-cancel-${order._id}` }).catch(() => {})
                await online.addEvent(order._id, "late_payment_released", source)
            }
            return { done: "ya estaba registrado" }
        }
        await online.addEvent(order._id, "authorized", `Stripe autorizó ${pi.amount_capturable} (${source})`)
        const sent = await OnlineOrder.findOneAndUpdate({ _id: order._id, "mailed.received": false }, { $set: { "mailed.received": true } }).select("_id").lean()
        if (sent) online.mailFor(claimed, "received")
        console.info(`Pedido online · autorizado · #${order.code}`)
        return { done: "autorizado" }
    }
    if (pi.status === "succeeded") {
        // No debería pasar (captura manual): si el pedido no estaba aceptado, se devuelve entero y queda para revisar
        await toReview(order, pi.id, "Stripe cobró sin esperar la confirmación", true)
        return { review: true }
    }
    if (pi.status === "canceled" && order.status === "draft") {
        const t = await OnlineOrder.findOneAndUpdate({ _id: order._id, status: "draft" }, { $set: { status: "cancelled" } }, { returnDocument: "after" }).lean()
        if (t) { await online.releaseDiscount(t); await online.addEvent(order._id, "payment_canceled", source) }
        return { done: "pago cancelado" }
    }
    return { done: `intento ${pi.status}` }
}

// Algo no cuadra: se libera (o devuelve) y queda para revisar
async function toReview(order, intentId, why, captured = false) {
    const t = await OnlineOrder.findOneAndUpdate({ _id: order._id, status: { $in: ["draft", "pending"] } }, { $set: { status: "review", "stripe.paymentIntentId": intentId, expireAt: null } }, { returnDocument: "after" }).lean()
    if (!t) return
    await online.releaseDiscount(t)
    await online.addEvent(order._id, "review", why)
    console.error(`Pedido online · REVISAR · #${order.code} · ${why} 🔴`)
    try {
        if (captured) await stripe().refunds.create({ payment_intent: intentId, metadata: { kind: "online", orderId: String(order._id), auto: "review" } }, { idempotencyKey: `online-review-refund-${order._id}` })
        else await stripe().paymentIntents.cancel(intentId, {}, { idempotencyKey: `online-review-cancel-${order._id}` })
    } catch (error) {
        await online.addEvent(order._id, "review_release_failed", error?.code || "error")
    }
}

// El aviso de Stripe se perdió: se le pregunta (como mucho cada 5 s por pedido)
async function syncOrder(order) {
    if (!stripeEnabled() || order.status !== "draft" || !order.stripe?.paymentIntentId) return order
    const last = order.stripe.syncedAt ? new Date(order.stripe.syncedAt).getTime() : 0
    if (Date.now() - last < SYNC_EVERY_MS) return order
    await OnlineOrder.updateOne({ _id: order._id }, { $set: { "stripe.syncedAt": new Date() } })
    try {
        await handleIntent(await stripe().paymentIntents.retrieve(order.stripe.paymentIntentId), "consulta")
    } catch (error) {
        console.error("Consulta a Stripe (online) 🔴", error?.code || error?.message)
    }
    return OnlineOrder.findById(order._id).lean()
}

// Borradores sin pagar después de 30 min: se pregunta a Stripe (por si pagó y el
// aviso no llegó); si no pagó, se cancela el intento y vuelve el descuento.
async function expireDrafts(filter = {}) {
    if (!stripeEnabled()) return
    const old = await OnlineOrder.find({ ...filter, status: "draft", createdAt: { $lt: new Date(Date.now() - DRAFT_MINUTES * 60_000) } }).limit(20).lean()
    for (const o of old) {
        try {
            if (o.stripe?.paymentIntentId) {
                const pi = await stripe().paymentIntents.retrieve(o.stripe.paymentIntentId)
                if (pi.status === "requires_capture" || pi.status === "succeeded") { await handleIntent(pi, "barrido"); continue }
                if (pi.status === "processing") continue
                if (pi.status !== "canceled") await stripe().paymentIntents.cancel(pi.id, { cancellation_reason: "abandoned" }, { idempotencyKey: `online-draft-cancel-${o._id}` })
            }
            const t = await OnlineOrder.findOneAndUpdate({ _id: o._id, status: "draft" }, { $set: { status: "cancelled" } }, { returnDocument: "after" }).lean()
            if (t) { await online.releaseDiscount(t); await online.addEvent(o._id, "draft_expired", "sin pagar en 30 min") }
        } catch (error) {
            console.error("Online borrador vencido 🔴", error?.code || error?.message)
        }
    }
}

// ─── Cobrar (al aceptar) y liberar (al rechazar o vencer) ────────────────────
// final: la autorización ya no se puede cobrar (no tiene sentido reintentar)
async function capture(order) {
    if (!stripeEnabled() || !order.stripe?.paymentIntentId) return { ok: false, final: false, code: "STRIPE_DISABLED" }
    try {
        const pi = await stripe().paymentIntents.capture(order.stripe.paymentIntentId, { amount_to_capture: order.totalCents }, { idempotencyKey: `online-capture-${order._id}` })
        if (pi.status === "succeeded") return { ok: true }
        return { ok: false, final: pi.status === "canceled", code: pi.status }
    } catch (error) {
        console.error("Stripe captura online 🔴", error?.type || "", error?.code || "")
        const st = await intentStatus(order)
        if (st === "succeeded") return { ok: true }
        if (st === "canceled") return { ok: false, final: true, code: error?.code || "canceled" }
        return { ok: false, final: error?.type === "StripeInvalidRequestError" && st !== "requires_capture", code: error?.code || "stripe" }
    }
}
async function cancelAuthorization(order) {
    if (!order.stripe?.paymentIntentId) return { ok: true } // nunca se autorizó
    if (!stripeEnabled()) return { ok: false, code: "STRIPE_DISABLED" }
    try {
        await stripe().paymentIntents.cancel(order.stripe.paymentIntentId, { cancellation_reason: "abandoned" }, { idempotencyKey: `online-cancel-${order._id}` })
        return { ok: true }
    } catch (error) {
        const st = await intentStatus(order)
        if (st === "canceled") return { ok: true }
        console.error("Stripe cancelar online 🔴", error?.type || "", error?.code || "", st)
        return { ok: false, code: error?.code || "stripe" }
    }
}
async function intentStatus(order) {
    if (!stripeEnabled() || !order.stripe?.paymentIntentId) return null
    try { return (await stripe().paymentIntents.retrieve(order.stripe.paymentIntentId)).status } catch { return null }
}

// ═════════════════════════════════════════════════════════════════════════════
//  Webhook (body crudo: se monta en index.js ANTES de express.json)
// ═════════════════════════════════════════════════════════════════════════════
const webhookLimiter = rateLimit({ windowMs: 60_000, limit: 600, standardHeaders: "draft-8", legacyHeaders: false, keyGenerator: clientKey, message: { code: "TOO_MANY_REQUESTS" } })
async function webhookHandler(req, res) {
    const secret = String(process.env.STRIPE_WEBHOOK_SECRET_ONLINE || "").trim()
    if (!stripeEnabled() || !secret) return res.status(503).json({ code: "STRIPE_DISABLED" })
    const sig = req.headers["stripe-signature"]
    if (typeof sig !== "string" || !Buffer.isBuffer(req.body)) return res.status(400).json({ code: "INVALID_SIGNATURE" })
    let event
    try {
        event = stripe().webhooks.constructEvent(req.body, sig, secret, 300)
    } catch {
        console.warn("Webhook online · firma inválida", String(req.headers["cf-connecting-ip"] || req.ip || ""))
        return res.status(400).json({ code: "INVALID_SIGNATURE" })
    }
    if (!!event.livemode !== keyLive()) return res.status(200).json({ received: true })
    const obj = event.data?.object || {}
    // Clave propia ("online:"): el mismo evento también le llega al webhook de mesas y no se pisan
    const key = `online:${event.id}`
    const expireAt = new Date(Date.now() + EVENT_KEEP_DAYS * 864e5)
    try {
        await StripeEvent.create({ eventId: key, type: event.type, livemode: !!event.livemode, objectId: obj.id || null, lockedUntil: new Date(Date.now() + 60_000), expireAt })
    } catch (error) {
        if (error?.code !== 11000) return fail(res, "Webhook online evento", error)
        const retaken = await StripeEvent.findOneAndUpdate(
            { eventId: key, $or: [{ status: "failed" }, { status: "processing", lockedUntil: { $lt: new Date() } }] },
            { $set: { status: "processing", lockedUntil: new Date(Date.now() + 60_000) }, $inc: { attempts: 1 } }
        ).lean()
        if (!retaken) return res.status(200).json({ received: true, duplicate: true })
    }
    try {
        const result = await handleEvent(event)
        await StripeEvent.updateOne({ eventId: key }, { $set: { status: result?.ignored ? "ignored" : "done", note: String(result?.ignored || result?.done || "").slice(0, 240), lockedUntil: null } })
        return res.status(200).json({ received: true })
    } catch (error) {
        await StripeEvent.updateOne({ eventId: key }, { $set: { status: "failed", note: String(error?.code || error?.message || "error").slice(0, 240), lockedUntil: null } })
        console.error(`Webhook online · ${event.type} 🔴`, error?.code || error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" }) // Stripe reintenta
    }
}
async function handleEvent(event) {
    const obj = event.data.object
    switch (event.type) {
        case "payment_intent.amount_capturable_updated": // autorizado (captura manual)
        case "payment_intent.succeeded":
        case "payment_intent.canceled": {
            if (obj.metadata?.kind !== "online" || !OBJECT_ID.test(obj.metadata?.orderId || "")) return { ignored: "no es un pedido online" }
            const pi = await stripe().paymentIntents.retrieve(obj.id) // no se confía en el payload
            if (pi.status === "canceled") {
                // La autorización venció o se canceló desde el panel de Stripe con el pedido sin responder
                const o = await OnlineOrder.findOneAndUpdate(
                    { _id: pi.metadata.orderId, "stripe.paymentIntentId": pi.id, status: "pending" },
                    { $set: { status: "rejecting", lockedUntil: new Date(Date.now() + 60_000), decision: { at: new Date(), by: { id: null, name: "Stripe" }, reasonCode: "pago", reason: "", unavailable: [] } } },
                    { returnDocument: "after" }
                ).lean()
                if (o) { await online.closeUnpaid(o, "expired", "Stripe canceló la autorización"); return { done: "autorización cancelada" } }
            }
            // succeeded de un pedido ya aceptado: es la captura nuestra (nada que hacer)
            if (pi.status === "succeeded") {
                const accepted = await OnlineOrder.exists({ _id: pi.metadata.orderId, "stripe.paymentIntentId": pi.id, status: { $in: ["accepting", "accepted", "ready", "completed"] } })
                if (accepted) return { done: "captura propia" }
            }
            return handleIntent(pi, "webhook")
        }
        default:
            return { ignored: `tipo ${event.type} no usado` }
    }
}
const webhook = [webhookLimiter, express.raw({ type: "application/json", limit: "512kb" }), webhookHandler]

module.exports = stripeRouterOnline
module.exports.webhook = webhook
module.exports.stripeEnabled = stripeEnabled
module.exports.syncOrder = syncOrder
module.exports.expireDrafts = expireDrafts
module.exports.capture = capture
module.exports.cancelAuthorization = cancelAuthorization
module.exports.intentStatus = intentStatus