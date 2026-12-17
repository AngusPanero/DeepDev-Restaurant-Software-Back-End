// ─────────────────────────────────────────────────────────────────────────────
// Cobros: QR / link de Stripe, estados, devoluciones y anulación.
//
//   QR de Stripe (camarero o caja, con su clave):
//     1. El servidor calcula lo que resta de la mesa y RESERVA el importe
//        (pendingCents) con una operación atómica: entre lo cobrado y lo
//        pendiente nunca se pasa del total, aunque dos equipos cobren a la vez.
//     2. Crea el cobro (Payment, "pending") y la sesión de Stripe Checkout con
//        el importe del servidor (el equipo no manda precios a Stripe).
//     3. El cliente escanea el QR y paga en su celular (tarjeta, Apple Pay, Google Pay).
//     4. Lo da por pagado SOLO el webhook firmado de Stripe, después de volver a
//        pedirle la sesión a Stripe y comprobar monto, moneda e ids. Si el webhook
//        se pierde, el servidor le pregunta a Stripe cuando el equipo consulta.
//     5. Si Stripe cobró pero no se puede sumar a la mesa (monto raro, mesa
//        cambiada), se devuelve solo y queda en "review" para revisar.
//
//   Efectivo / datáfono propio / otro: los registra tableRouter (/pay) y quedan
//   en este mismo registro (Payment) para las métricas.
//
//   Devoluciones (parciales o totales) y anular un cobro ya hecho: solo Caja o
//   el dueño, desde la pantalla de caja, con SU clave. Las de Stripe van por la
//   API y las confirma el webhook; las de efectivo y datáfono se registran.
//   Nunca se devuelve más que importe + propina (reserva atómica).
//
//   Propina que quedó en la mesa (efectivo, o tarjeta cobrada aparte en el
//   datáfono): Caja o el dueño la cargan en la venta YA CERRADA, con SU clave,
//   hasta 24 h después del cierre. Se suma a la propina de la venta; una carga
//   equivocada se anula (queda registrada, no se borra).
//
//   Seguridad: firma del equipo + empleado en cada ruta, local y restaurante
//   SIEMPRE del equipo, zod estricto, claves de idempotencia en cada llamada a
//   Stripe, eventos de Stripe procesados una sola vez, errores genéricos.
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const mongoose = require("mongoose")
const { rateLimit } = require("express-rate-limit")
const { clientKey } = require("../middleware/rateLimitMiddleware")
const { z } = require("zod")
const Stripe = require("stripe")
const stripeRouter = express.Router()

const Payment = require("../models/PaymentSchema")
const StripeEvent = require("../models/StripeEventSchema")
const TableSession = require("../models/TableSessionSchema")
const Sale = require("../models/SaleSchema")
const Order = require("../models/OrderSchema")
const Employee = require("../models/EmployeeSchema")
const Branch = require("../models/BranchSchema")
const Tenant = require("../models/TenantSchema")
const { serverCurrency } = Tenant
const { sendPaymentReceipt } = require("./contactRouter")
const { deviceAuth, requireStaff, deviceLimiter, checkEmployeePin } = require("./deviceRouter")
const { localToUtc } = require("./reservationRouter")
const { line } = require("../utils/validators")

const { REFUND_REASONS, MAX_EVENTS } = Payment
const SALA_ROLES = ["camarero", "encargado", "caja", "admin"]
const DESK_ROLES = ["caja", "admin"]
const OBJECT_ID = /^[a-f0-9]{24}$/i
const TABLE_KEY = /^[a-z0-9-]{1,24}$/
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const YMD = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/
const MAX_CENTS = 99_999_999
const MAX_TIP_CENTS = 50_000
const MAX_REFUNDS = 20
const TABLE_TIP_WINDOW_MS = 24 * 60 * 60 * 1000 // propina en mesa: hasta 24 h después de cerrar
const { MAX_TABLE_TIPS } = Sale
const QR_MINUTES = 31        // Stripe exige al menos 30 min de vida para una sesión de Checkout
const EMAIL_LINK_MINUTES = 23 * 60 // enlace por mail (pedido por teléfono): Stripe permite hasta 24 h
const SYNC_EVERY_MS = 4000   // preguntarle a Stripe por un QR como mucho cada 4 s
const MIN_CHARGE = { EUR: 50, CHF: 50 } // mínimos de Stripe (ARS lo valida Stripe)
const EVENT_KEEP_DAYS = 90

// ─── Stripe ───────────────────────────────────────────────────────────────────
// Sin STRIPE_SECRET_KEY el QR queda apagado (503) y efectivo/datáfono siguen andando.
let client = null
const secretKey = () => String(process.env.STRIPE_SECRET_KEY || "").trim()
const keyLive = () => /^(sk|rk)_live_/.test(secretKey())
function stripe() {
    if (client) return client
    if (!/^(sk|rk)_(test|live)_[A-Za-z0-9]+$/.test(secretKey())) return null
    client = Stripe(secretKey(), { maxNetworkRetries: 2, timeout: 15000, appInfo: { name: "DeepDev Restaurant" } })
    return client
}
const stripeEnabled = () => !!stripe()

// Errores de Stripe → log sin datos sensibles; al cliente un código genérico
function stripeFail(res, label, error) {
    console.error(`${label} 🔴`, error?.type || "", error?.code || "", error?.message || "")
    if (error?.code === "amount_too_small") return res.status(409).json({ code: "AMOUNT_TOO_SMALL" })
    return res.status(502).json({ code: "STRIPE_ERROR" })
}

// ─── Ayudas ───────────────────────────────────────────────────────────────────
const bad = (res) => res.status(400).json({ code: "VALIDATION_ERROR" })
const fail = (res, label, error) => {
    console.error(`${label} 🔴`, error?.message)
    return res.status(500).json({ code: "INTERNAL_ERROR" })
}
const scope = (req) => ({ tenantId: req.device.tenantId, branchId: req.device.branchId })
const who = (req) => ({ id: new mongoose.Types.ObjectId(req.staff.id), name: req.staff.name })
const pinSchema = z.string().regex(/^\d{4,6}$/)
const cleanNote = (s) => String(s || "").replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, 200)
const frontUrl = () => String(process.env.FRONT_END || "").trim().replace(/^(["'])(.*)\1$/, "$2").replace(/\/+$/, "")
// Cuánto de una mesa se puede cobrar todavía (lo pendiente de QR también cuenta)
const dueOf = (s) => Math.max(0, s.totalCents - s.paidCents - (s.pendingCents || 0))
// Condición atómica sobre pendingCents: los documentos viejos no tienen el campo (null = 0)
const pendingIs = (n) => (n ? n : { $in: [0, null] })

// Historia del cobro: append-only, se guardan las últimas MAX_EVENTS
const addEvent = (paymentId, type, note = "") =>
    Payment.updateOne({ _id: paymentId }, { $push: { events: { $each: [{ type, at: new Date(), note: cleanNote(note) }], $slice: -MAX_EVENTS } } })

// ─── Salida ───────────────────────────────────────────────────────────────────
function paymentOut(p) {
    return {
        id: String(p._id), method: p.method, provider: p.provider, status: p.status,
        amountCents: p.amountCents, tipCents: p.tipCents || 0, refundedCents: p.refundedCents || 0,
        refundableCents: p.status === "succeeded" ? Math.max(0, p.amountCents + (p.tipCents || 0) - (p.refundedCents || 0)) : 0,
        tableKey: p.tableKey, tableLabel: p.tableLabel, reference: p.reference || "",
        by: p.createdBy?.name ?? "", at: p.createdAt, paidAt: p.paidAt ?? null, sessionId: String(p.sessionId),
        closed: !!p.saleId, disputed: !!p.stripe?.disputed,
        lastError: p.status === "pending" || p.status === "failed" ? p.stripe?.lastError ?? null : null,
        // El link del QR solo mientras se puede pagar
        qr: p.status === "pending" && p.stripe?.url ? { url: p.stripe.url, expiresAt: p.stripe.expiresAt } : null,
        via: p.stripe?.via || "qr", emailSends: p.stripe?.emailSends || 0, emailedAt: p.stripe?.emailedAt || null,
        refunds: (p.refunds || []).map((r) => ({
            id: String(r._id), amountCents: r.amountCents, reason: r.reason, note: r.note || "", status: r.status,
            by: r.by?.name ?? "", at: r.at, doneAt: r.doneAt ?? null,
        })),
    }
}

// ═════════════════════════════════════════════════════════════════════════════
//  Mesa: reservar, sumar y liberar importes
// ═════════════════════════════════════════════════════════════════════════════
// Suelta la reserva de un QR (una sola vez por cobro: reserved true → false)
async function releaseReservation(payment) {
    const got = await Payment.findOneAndUpdate({ _id: payment._id, reserved: true }, { $set: { reserved: false } }).select("_id").lean()
    if (!got) return
    await TableSession.updateOne({ _id: payment.sessionId, pendingCents: { $gte: payment.amountCents } }, { $inc: { pendingCents: -payment.amountCents } })
}

// Suma a la mesa un QR ya pagado. Devuelve false si no se pudo (mesa cerrada o cambiada).
async function applyToTable(payment) {
    const entryId = new mongoose.Types.ObjectId()
    const filter = { _id: payment.sessionId, status: "open", "payments.paymentId": { $ne: payment._id } }
    const inc = { paidCents: payment.amountCents, tipCents: payment.tipCents || 0 }
    if (payment.reserved) {
        filter.pendingCents = { $gte: payment.amountCents }
        inc.pendingCents = -payment.amountCents
    }
    const s = await TableSession.findOne({ _id: payment.sessionId }).select("totalCents paidCents pendingCents status").lean()
    if (!s || s.status !== "open") return false
    // Sin reserva (se había cancelado y el cliente pagó igual): solo si todavía entra
    if (!payment.reserved) filter.paidCents = { $lte: s.totalCents - (s.pendingCents || 0) - payment.amountCents }
    else filter.paidCents = { $lte: s.totalCents - payment.amountCents }
    filter.totalCents = s.totalCents
    const up = await TableSession.updateOne(filter, {
        $inc: inc,
        $push: { payments: { _id: entryId, method: payment.method, amountCents: payment.amountCents, tipCents: payment.tipCents || 0, at: payment.paidAt || new Date(), by: payment.createdBy?.id ? payment.createdBy : { id: new mongoose.Types.ObjectId(), name: "Stripe" }, clientOpId: payment.clientOpId, paymentId: payment._id, refundedCents: 0 } },
    })
    if (!up.matchedCount) return false
    await Payment.updateOne({ _id: payment._id }, { $set: { applied: true, reserved: false, sessionPaymentId: entryId } })
    return true
}

// ═════════════════════════════════════════════════════════════════════════════
//  Estado del QR (webhook y consultas): una sola función para los dos caminos
// ═════════════════════════════════════════════════════════════════════════════
// cs = sesión de Checkout pedida A STRIPE (nunca la que manda un equipo)
async function syncCheckout(cs, source) {
    const payment = await Payment.findOne({ "stripe.checkoutSessionId": cs.id }).lean()
    if (!payment) return { ignored: "sesión de Checkout desconocida" }
    // Los ids que pusimos al crearla tienen que coincidir (otra app en la misma cuenta, eventos cruzados)
    if (cs.metadata?.paymentId !== String(payment._id) || cs.metadata?.tenantId !== String(payment.tenantId)) {
        await addEvent(payment._id, "mismatch", `metadata no coincide (${source})`)
        return { ignored: "metadata distinta" }
    }
    await Payment.updateOne({ _id: payment._id }, { $set: { "stripe.syncedAt": new Date(), "stripe.livemode": !!cs.livemode } })

    if (cs.status === "complete" && cs.payment_status === "paid") {
        const expected = payment.amountCents + (payment.tipCents || 0)
        const intentId = typeof cs.payment_intent === "string" ? cs.payment_intent : cs.payment_intent?.id ?? null
        // Pasa a pagado UNA sola vez (dos webhooks o webhook + consulta a la vez → uno gana)
        const claimed = await Payment.findOneAndUpdate(
            { _id: payment._id, status: { $in: ["pending", "expired", "cancelled", "failed"] } },
            { $set: { status: "succeeded", paidAt: new Date(), "stripe.paymentIntentId": intentId, "stripe.url": null } },
            { returnDocument: "after" }
        ).lean()
        if (!claimed) return { done: "ya estaba registrado" }
        await addEvent(payment._id, "paid", `Stripe confirmó el pago (${source})`)
        // Monto y moneda tienen que ser exactamente los del servidor
        if (cs.amount_total !== expected || String(cs.currency).toUpperCase() !== payment.currency) {
            await toReview(claimed, intentId, `monto o moneda distintos: ${cs.amount_total} ${cs.currency}`, cs.amount_total)
            return { review: true }
        }
        const ok = await applyToTable(claimed)
        if (!ok) {
            await toReview(claimed, intentId, "no se pudo sumar a la mesa (cerrada o cambiada)", expected)
            return { review: true }
        }
        console.info(`Cobro QR · pagado · ${payment._id} · mesa ${payment.tableLabel}`)
        // Comprobante al cliente (una sola vez: solo quien pasó el cobro a "pagado" llega acá). Sin await.
        receiptFor(claimed, cs).catch((e) => console.error("Comprobante de pago 🔴", e?.message))
        return { done: "pagado" }
    }
    if (cs.status === "expired") {
        const t = await Payment.findOneAndUpdate({ _id: payment._id, status: "pending" }, { $set: { status: "expired", "stripe.url": null } }, { returnDocument: "after" }).lean()
        if (t) { await releaseReservation(t); await addEvent(payment._id, "expired", `el QR venció (${source})`) }
        return { done: "vencido" }
    }
    return { done: "sigue pendiente" }
}

// Comprobante por mail: el email lo cargó el cliente en Stripe y no se guarda en la base
async function receiptFor(payment, cs) {
    const to = cs.customer_details?.email
    if (typeof to !== "string" || !to) return
    const [tenant, branch] = await Promise.all([
        Tenant.findOne({ _id: payment.tenantId }).select("name").lean(),
        Branch.findOne({ _id: payment.branchId, tenantId: payment.tenantId }).select("name timezone languages").lean(),
    ])
    // Idioma: el primero del local (español de España si el local está en Europa)
    const first = String(branch?.languages?.[0] || "es")
    const language = first.startsWith("es") && String(branch?.timezone || "").startsWith("Europe/") ? "es-ES" : first
    const r = await sendPaymentReceipt({
        to, language, restaurant: tenant?.name || branch?.name || "", branch: tenant?.name && branch?.name ? branch.name : "",
        tableLabel: payment.tableLabel, amountCents: payment.amountCents, tipCents: payment.tipCents || 0, currency: payment.currency,
        paidAt: payment.paidAt || new Date(), timezone: branch?.timezone, reference: String(payment._id).slice(-8).toUpperCase(),
    })
    await addEvent(payment._id, r.sent ? "receipt_sent" : "receipt_not_sent", r.sent ? "comprobante enviado al cliente" : "no se pudo enviar el comprobante")
}

// Algo no cuadra con un cobro que Stripe ya hizo: se devuelve entero y queda para revisar
async function toReview(payment, intentId, why, amountToRefund) {
    await Payment.updateOne({ _id: payment._id }, { $set: { status: "review" } })
    await releaseReservation(payment)
    await addEvent(payment._id, "review", why)
    console.error(`Cobro QR · REVISAR · ${payment._id} · ${why} 🔴`)
    if (!intentId || !amountToRefund) return
    try {
        await stripe().refunds.create(
            { payment_intent: intentId, metadata: { paymentId: String(payment._id), tenantId: String(payment.tenantId), auto: "review" } },
            { idempotencyKey: `review-${payment._id}` }
        )
        await addEvent(payment._id, "auto_refund", "devolución automática pedida a Stripe")
    } catch (error) {
        await addEvent(payment._id, "auto_refund_failed", error?.code || "error")
        console.error("Devolución automática 🔴", error?.code || error?.message)
    }
}

// Si el webhook se perdió: el servidor le pregunta a Stripe (como mucho cada 4 s por cobro)
async function refreshFromStripe(payment, force = false) {
    if (!stripeEnabled() || payment.status !== "pending" || !payment.stripe?.checkoutSessionId) return payment
    const last = payment.stripe.syncedAt ? new Date(payment.stripe.syncedAt).getTime() : 0
    if (!force && Date.now() - last < SYNC_EVERY_MS) return payment
    await Payment.updateOne({ _id: payment._id }, { $set: { "stripe.syncedAt": new Date() } })
    try {
        const cs = await stripe().checkout.sessions.retrieve(payment.stripe.checkoutSessionId)
        await syncCheckout(cs, "consulta")
    } catch (error) {
        console.error("Consulta a Stripe 🔴", error?.code || error?.message)
    }
    return Payment.findById(payment._id).lean()
}

// Cobros de Stripe pendientes de la mesa (webhook perdido o demorado): se resuelven al consultar la mesa.
// Vencidos: se pregunta siempre. Vigentes (QR o enlace por mail, que puede pagarse horas después
// sin que nadie tenga abierta la pantalla del QR): como mucho cada SYNC_EVERY_MS por cobro.
async function reconcileSession(sessionId) {
    const now = new Date()
    const pending = await Payment.find({ sessionId, status: "pending", provider: "stripe", "stripe.checkoutSessionId": { $type: "string" } })
        .sort({ createdAt: -1 }).limit(5).lean()
    for (const p of pending) await refreshFromStripe(p, !(new Date(p.stripe?.expiresAt) > now))
}

// ═════════════════════════════════════════════════════════════════════════════
//  Devoluciones: efecto en la mesa (abierta) o en la venta (ya cerrada)
// ═════════════════════════════════════════════════════════════════════════════
// sign = 1 aplica, -1 deshace (una devolución de Stripe que falló después de "succeeded")
async function refundEffect(payment, refund, sign) {
    const amountPart = refund.amountCents - (refund.tipPartCents || 0)
    const tipPart = refund.tipPartCents || 0
    if (payment.applied && payment.sessionPaymentId) {
        const open = await TableSession.updateOne(
            { _id: payment.sessionId, status: "open", "payments._id": payment.sessionPaymentId, ...(sign > 0 ? { paidCents: { $gte: amountPart } } : {}) },
            { $inc: { paidCents: -amountPart * sign, tipCents: -tipPart * sign, "payments.$.refundedCents": refund.amountCents * sign } }
        )
        if (open.matchedCount) return "mesa"
    }
    const sale = await Sale.updateOne(
        { sessionId: payment.sessionId, tenantId: payment.tenantId },
        sign > 0
            ? { $inc: { refundedCents: amountPart, refundedTipCents: tipPart }, $push: { refunds: { paymentId: payment._id, refundId: refund._id, method: payment.method, amountCents: refund.amountCents, tipPartCents: tipPart, reason: refund.reason, at: new Date() } } }
            : { $inc: { refundedCents: -amountPart, refundedTipCents: -tipPart }, $pull: { refunds: { refundId: refund._id } } }
    )
    if (!sale.matchedCount) return "nada"
    // Club: con la venta ya cerrada, recalcula puntos y sello con lo que quedó cobrado
    // (require diferido: loyaltyRouter no depende de este archivo)
    await require("./loyaltyRouter").onSaleRefund(payment.sessionId).catch((e) => console.error("Club · devolución 🔴", e?.message))
    return "venta"
}

// Marca la devolución como hecha (una sola vez) y la descuenta de la mesa o la venta
async function completeRefund(paymentId, refundId) {
    const p = await Payment.findOneAndUpdate(
        { _id: paymentId, refunds: { $elemMatch: { _id: refundId, status: "pending" } } },
        { $set: { "refunds.$.status": "succeeded", "refunds.$.doneAt": new Date() } },
        { returnDocument: "after" }
    ).lean()
    if (!p) return
    const r = p.refunds.find((x) => String(x._id) === String(refundId))
    const marked = await Payment.updateOne({ _id: paymentId, refunds: { $elemMatch: { _id: refundId, applied: false } } }, { $set: { "refunds.$.applied": true } })
    if (marked.modifiedCount ?? marked.matchedCount) {
        const where = await refundEffect(p, r, 1)
        await addEvent(paymentId, "refund_done", `${r.amountCents} devueltos (${where})`)
    }
}

// La devolución no se hizo (o Stripe la revirtió): se libera lo reservado y se deshace el efecto
async function failRefund(paymentId, refundId, status, why) {
    const before = await Payment.findOneAndUpdate(
        { _id: paymentId, refunds: { $elemMatch: { _id: refundId, status: { $in: ["pending", "succeeded"] } } } },
        { $set: { "refunds.$.status": status, "refunds.$.error": cleanNote(why).slice(0, 200), "refunds.$.doneAt": new Date() } },
        { returnDocument: "before" }
    ).lean()
    if (!before) return
    const r = before.refunds.find((x) => String(x._id) === String(refundId))
    await Payment.updateOne({ _id: paymentId }, { $inc: { refundedCents: -r.amountCents, refundedTipCents: -(r.tipPartCents || 0) } })
    if (r.applied) {
        await Payment.updateOne({ _id: paymentId, refunds: { $elemMatch: { _id: refundId } } }, { $set: { "refunds.$.applied": false } })
        await refundEffect(before, r, -1)
    }
    await addEvent(paymentId, "refund_failed", `${r.amountCents} · ${why}`)
}

// Reserva y registra una devolución. Para Stripe la pide a la API; el resto se da por hecha.
async function createRefund(payment, { amountCents, reason, note, clientOpId, by }) {
    const total = payment.amountCents + (payment.tipCents || 0)
    const remaining = total - (payment.refundedCents || 0)
    if (amountCents > remaining) return { status: 409, body: { code: "REFUND_EXCEEDS", refundableCents: remaining } }
    if ((payment.refunds || []).length >= MAX_REFUNDS) return { status: 409, body: { code: "TOO_MANY_REFUNDS" } }
    // Primero sale del importe, después de la propina
    const amountLeft = payment.amountCents - ((payment.refundedCents || 0) - (payment.refundedTipCents || 0))
    const tipPart = Math.max(0, amountCents - Math.max(0, amountLeft))
    const refundId = new mongoose.Types.ObjectId()
    const stripeSide = payment.provider === "stripe"
    // Atómico: nadie más devolvió en el medio y el mismo pedido no entra dos veces
    const reserved = await Payment.findOneAndUpdate(
        { _id: payment._id, status: "succeeded", refundedCents: payment.refundedCents || 0, "refunds.clientOpId": { $ne: clientOpId } },
        {
            $inc: { refundedCents: amountCents, refundedTipCents: tipPart },
            $push: { refunds: { _id: refundId, amountCents, tipPartCents: tipPart, reason, note: cleanNote(note), status: "pending", by, at: new Date(), clientOpId, applied: false, stripeRefundId: null } },
        },
        { returnDocument: "after" }
    ).lean()
    if (!reserved) {
        const now = await Payment.findById(payment._id).lean()
        if ((now?.refunds || []).some((r) => r.clientOpId === clientOpId)) return { status: 200, body: { payment: paymentOut(now), duplicate: true } }
        return { status: 409, body: { code: "PAYMENT_CHANGED" } }
    }
    await addEvent(payment._id, "refund_requested", `${amountCents} · ${reason} · ${by.name}`)

    if (!stripeSide) {
        // Efectivo, datáfono u otro: el dinero se devuelve en el local; acá queda registrado
        await completeRefund(payment._id, refundId)
        return { status: 201, body: { payment: paymentOut(await Payment.findById(payment._id).lean()) } }
    }
    if (!stripeEnabled() || !payment.stripe?.paymentIntentId) {
        await failRefund(payment._id, refundId, "failed", "Stripe no disponible")
        return { status: 503, body: { code: "STRIPE_DISABLED" } }
    }
    try {
        const r = await stripe().refunds.create(
            {
                payment_intent: payment.stripe.paymentIntentId, amount: amountCents,
                reason: reason === "duplicado" ? "duplicate" : "requested_by_customer",
                metadata: { paymentId: String(payment._id), refundId: String(refundId), tenantId: String(payment.tenantId) },
            },
            { idempotencyKey: `refund-${refundId}` }
        )
        await Payment.updateOne({ _id: payment._id, refunds: { $elemMatch: { _id: refundId } } }, { $set: { "refunds.$.stripeRefundId": r.id } })
        if (r.status === "succeeded") await completeRefund(payment._id, refundId)
        else if (r.status === "failed" || r.status === "canceled") await failRefund(payment._id, refundId, r.status === "failed" ? "failed" : "cancelled", r.failure_reason || r.status)
        // pending / requires_action: lo confirma el webhook
    } catch (error) {
        await failRefund(payment._id, refundId, "failed", error?.code || "error de Stripe")
        console.error("Devolución Stripe 🔴", error?.type || "", error?.code || "")
        return { status: 502, body: { code: "STRIPE_ERROR" } }
    }
    return { status: 201, body: { payment: paymentOut(await Payment.findById(payment._id).lean()) } }
}

// Devolución que viene de Stripe (webhook): pedida desde acá o hecha en el panel de Stripe
async function syncRefund(refund) {
    let payment = refund.metadata?.paymentId && OBJECT_ID.test(refund.metadata.paymentId)
        ? await Payment.findOne({ _id: refund.metadata.paymentId, provider: "stripe" }).lean()
        : null
    if (!payment) payment = await Payment.findOne({ "refunds.stripeRefundId": refund.id }).lean()
    const intentId = typeof refund.payment_intent === "string" ? refund.payment_intent : refund.payment_intent?.id
    if (!payment && intentId) payment = await Payment.findOne({ "stripe.paymentIntentId": intentId }).lean()
    if (!payment) return { ignored: "devolución de un cobro desconocido" }
    if (intentId && payment.stripe?.paymentIntentId && intentId !== payment.stripe.paymentIntentId) return { ignored: "payment_intent distinto" }
    if (refund.metadata?.auto === "review") { await addEvent(payment._id, "auto_refund_" + refund.status, String(refund.amount)); return { done: "auto" } }

    let entry = (payment.refunds || []).find((r) => r.stripeRefundId === refund.id || String(r._id) === refund.metadata?.refundId)
    if (!entry) {
        // Hecha desde el panel de Stripe: se registra igual (si entra en lo que se puede devolver)
        const made = await createExternalRefund(payment, refund)
        if (!made) return { ignored: "devolución externa que no entra" }
        payment = await Payment.findById(payment._id).lean()
        entry = payment.refunds.find((r) => r.stripeRefundId === refund.id)
    } else if (!entry.stripeRefundId) {
        await Payment.updateOne({ _id: payment._id, refunds: { $elemMatch: { _id: entry._id } } }, { $set: { "refunds.$.stripeRefundId": refund.id } })
    }
    if (refund.status === "succeeded") await completeRefund(payment._id, entry._id)
    else if (refund.status === "failed" || refund.status === "canceled") await failRefund(payment._id, entry._id, refund.status === "failed" ? "failed" : "cancelled", refund.failure_reason || refund.status)
    return { done: refund.status }
}
async function createExternalRefund(payment, refund) {
    const total = payment.amountCents + (payment.tipCents || 0)
    if (payment.status !== "succeeded" || refund.amount > total - (payment.refundedCents || 0)) {
        await addEvent(payment._id, "external_refund_mismatch", `${refund.amount}`)
        return false
    }
    const amountLeft = payment.amountCents - ((payment.refundedCents || 0) - (payment.refundedTipCents || 0))
    const tipPart = Math.max(0, refund.amount - Math.max(0, amountLeft))
    const up = await Payment.updateOne(
        { _id: payment._id, refundedCents: payment.refundedCents || 0, "refunds.stripeRefundId": { $ne: refund.id } },
        {
            $inc: { refundedCents: refund.amount, refundedTipCents: tipPart },
            $push: { refunds: { amountCents: refund.amount, tipPartCents: tipPart, reason: "otro", note: "Hecha desde el panel de Stripe", status: "pending", stripeRefundId: refund.id, by: { id: null, name: "Panel de Stripe" }, at: new Date(), clientOpId: `stripe-${refund.id}`.slice(0, 64), applied: false } },
        }
    )
    return !!up.matchedCount
}

// ═════════════════════════════════════════════════════════════════════════════
//  Webhook de Stripe (body crudo: se monta en index.js ANTES de express.json)
// ═════════════════════════════════════════════════════════════════════════════
// Holgado (Stripe manda ráfagas); la firma igual frena todo lo que no venga de Stripe
const webhookLimiter = rateLimit({
    windowMs: 60 * 1000, limit: 600, standardHeaders: "draft-8", legacyHeaders: false, keyGenerator: clientKey,
    message: { code: "TOO_MANY_REQUESTS" },
})

async function webhookHandler(req, res) {
    const secret = String(process.env.STRIPE_WEBHOOK_SECRET || "").trim()
    if (!stripeEnabled() || !secret) return res.status(503).json({ code: "STRIPE_DISABLED" })
    const sig = req.headers["stripe-signature"]
    if (typeof sig !== "string" || !Buffer.isBuffer(req.body)) return res.status(400).json({ code: "INVALID_SIGNATURE" })
    let event
    try {
        // Firma HMAC sobre los bytes exactos + tolerancia de 5 min (frena reenvíos viejos)
        event = stripe().webhooks.constructEvent(req.body, sig, secret, 300)
    } catch {
        console.warn("Webhook Stripe · firma inválida", String(req.headers["cf-connecting-ip"] || req.ip || ""))
        return res.status(400).json({ code: "INVALID_SIGNATURE" })
    }
    // Un evento de prueba no puede mover plata real (ni al revés)
    if (!!event.livemode !== keyLive()) {
        console.warn(`Webhook Stripe · modo cambiado ignorado (${event.type})`)
        return res.status(200).json({ received: true })
    }
    const obj = event.data?.object || {}
    const expireAt = new Date(Date.now() + EVENT_KEEP_DAYS * 24 * 60 * 60 * 1000)
    // Cada evento se procesa una sola vez (si falló, el reintento de Stripe lo vuelve a tomar)
    try {
        await StripeEvent.create({ eventId: event.id, type: event.type, livemode: !!event.livemode, objectId: obj.id || null, lockedUntil: new Date(Date.now() + 60_000), expireAt })
    } catch (error) {
        if (error?.code !== 11000) return fail(res, "Webhook Stripe evento", error)
        const retaken = await StripeEvent.findOneAndUpdate(
            { eventId: event.id, $or: [{ status: "failed" }, { status: "processing", lockedUntil: { $lt: new Date() } }] },
            { $set: { status: "processing", lockedUntil: new Date(Date.now() + 60_000) }, $inc: { attempts: 1 } }
        ).lean()
        if (!retaken) return res.status(200).json({ received: true, duplicate: true })
    }
    try {
        const result = await handleEvent(event)
        await StripeEvent.updateOne({ eventId: event.id }, { $set: { status: result?.ignored ? "ignored" : "done", note: cleanNote(result?.ignored || result?.done || "").slice(0, 240), lockedUntil: null } })
        return res.status(200).json({ received: true })
    } catch (error) {
        await StripeEvent.updateOne({ eventId: event.id }, { $set: { status: "failed", note: cleanNote(error?.code || error?.message || "error"), lockedUntil: null } })
        console.error(`Webhook Stripe · ${event.type} 🔴`, error?.code || error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" }) // Stripe reintenta
    }
}

async function handleEvent(event) {
    const obj = event.data.object
    switch (event.type) {
        case "checkout.session.completed":
        case "checkout.session.async_payment_succeeded":
        case "checkout.session.async_payment_failed":
        case "checkout.session.expired": {
            // No se confía en el payload: se le pide la sesión a Stripe
            const cs = await stripe().checkout.sessions.retrieve(obj.id)
            if (event.type === "checkout.session.async_payment_failed") {
                const p = await Payment.findOne({ "stripe.checkoutSessionId": cs.id }).lean()
                if (p) await addEvent(p._id, "async_failed", "el pago diferido falló")
            }
            return syncCheckout(cs, "webhook")
        }
        case "payment_intent.payment_failed": {
            const p = obj.metadata?.paymentId && OBJECT_ID.test(obj.metadata.paymentId)
                ? await Payment.findOne({ _id: obj.metadata.paymentId, provider: "stripe" }).lean()
                : null
            if (!p) return { ignored: "intento de otro cobro" }
            // Solo el código (sin datos de la tarjeta)
            const code = String(obj.last_payment_error?.decline_code || obj.last_payment_error?.code || "rechazado").slice(0, 60)
            await Payment.updateOne({ _id: p._id }, { $inc: { "stripe.failedAttempts": 1 }, $set: { "stripe.lastError": code } })
            await addEvent(p._id, "attempt_failed", code)
            return { done: "intento rechazado" }
        }
        case "refund.created":
        case "refund.updated":
        case "refund.failed": {
            const refund = await stripe().refunds.retrieve(obj.id)
            return syncRefund(refund)
        }
        case "charge.refunded": {
            // Devoluciones hechas en el panel de Stripe: se traen todas las del cobro
            const intentId = typeof obj.payment_intent === "string" ? obj.payment_intent : obj.payment_intent?.id
            if (!intentId) return { ignored: "sin payment_intent" }
            const list = await stripe().refunds.list({ payment_intent: intentId, limit: 100 })
            for (const r of list.data) await syncRefund(r)
            return { done: `${list.data.length} devoluciones revisadas` }
        }
        case "charge.dispute.created":
        case "charge.dispute.closed": {
            const intentId = typeof obj.payment_intent === "string" ? obj.payment_intent : obj.payment_intent?.id
            const p = intentId ? await Payment.findOne({ "stripe.paymentIntentId": intentId }).lean() : null
            if (!p) return { ignored: "disputa de otro cobro" }
            await Payment.updateOne({ _id: p._id }, { $set: { "stripe.disputed": event.type === "charge.dispute.created" || obj.status !== "won" } })
            await addEvent(p._id, event.type === "charge.dispute.created" ? "dispute_opened" : `dispute_${obj.status}`, String(obj.amount ?? ""))
            console.warn(`Cobro QR · disputa · ${p._id} · ${obj.status}`)
            return { done: "disputa registrada" }
        }
        default:
            return { ignored: `tipo ${event.type} no usado` }
    }
}

const webhook = [webhookLimiter, express.raw({ type: "application/json", limit: "512kb" }), webhookHandler]

// ═════════════════════════════════════════════════════════════════════════════
//  Equipos del local
// ═════════════════════════════════════════════════════════════════════════════
const needsSala = (req, res, next) =>
    (req.restaurant.modules || []).includes("sala") ? next() : res.status(403).json({ code: "MODULE_REQUIRED", module: "sala" })
const guards = [deviceLimiter, deviceAuth, requireStaff(SALA_ROLES), needsSala]
// Devoluciones y lista de cobros: solo la pantalla de caja con Caja o el dueño adentro
const deskOnly = (req, res, next) =>
    req.device.kind === "caja" && DESK_ROLES.includes(req.staff.role) ? next() : res.status(403).json({ code: "FORBIDDEN" })
const validTable = (req, res, next) => (TABLE_KEY.test(req.params.tableKey) ? next() : res.status(404).json({ code: "NOT_FOUND" }))
const validPayment = (req, res, next) => (OBJECT_ID.test(req.params.paymentId) ? next() : res.status(404).json({ code: "NOT_FOUND" }))
// Un cobro se busca SIEMPRE con el local del equipo: el de otro local da 404
const findPayment = (req) => Payment.findOne({ _id: req.params.paymentId, ...scope(req) }).lean()

async function staffPin(req, res, pin) {
    const check = await checkEmployeePin(req.staff.id, req.device.tenantId, pin)
    if (!check.ok) { res.status(check.status).json(check.body); return false }
    return true
}

// ── Generar QR ────────────────────────────────────────────────────────────────
const qrSchema = z.strictObject({
    clientOpId: z.string().regex(UUID),
    amountCents: z.number().int().min(1).max(MAX_CENTS),
    tipCents: z.number().int().min(0).max(MAX_TIP_CENTS).default(0),
    pin: pinSchema,
    // email: el mismo cobro de Stripe, pero el enlace se manda por mail (contactRouter) y dura más
    via: z.enum(["qr", "email"]).default("qr"),
})
stripeRouter.post("/device/tables/:tableKey/payments/qr", ...guards, validTable, async (req, res) => {
    if (!stripeEnabled()) return res.status(503).json({ code: "STRIPE_DISABLED" })
    const parsed = qrSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    const { clientOpId, amountCents, tipCents, pin, via } = parsed.data
    const currency = serverCurrency()
    try {
        const session = await TableSession.findOne({ ...scope(req), tableKey: req.params.tableKey, status: "open" }).lean()
        if (!session) return res.status(409).json({ code: "TABLE_NOT_OPEN" })
        // Reintento del mismo cobro (se cortó la wifi): devuelve el mismo QR
        const same = await Payment.findOne({ tenantId: req.device.tenantId, clientOpId }).lean()
        if (same) {
            if (String(same.sessionId) !== String(session._id)) return res.status(409).json({ code: "DUPLICATE_OPERATION" })
            return res.status(200).json({ payment: paymentOut(same), duplicate: true })
        }
        if (!(await staffPin(req, res, pin))) return
        if (MIN_CHARGE[currency] && amountCents + tipCents < MIN_CHARGE[currency]) return res.status(409).json({ code: "AMOUNT_TOO_SMALL" })
        const due = dueOf(session)
        if (amountCents > due) return res.status(409).json({ code: "AMOUNT_EXCEEDS_DUE", dueCents: due })

        // 1) Reserva atómica: total igual, lo pendiente igual y entre todo no se pasa
        const reserved = await TableSession.updateOne(
            { _id: session._id, status: "open", totalCents: session.totalCents, pendingCents: pendingIs(session.pendingCents || 0), paidCents: { $lte: session.totalCents - (session.pendingCents || 0) - amountCents } },
            { $inc: { pendingCents: amountCents } }
        )
        if (!reserved.matchedCount) return res.status(409).json({ code: "TABLE_CHANGED" })

        // 2) El cobro queda registrado ANTES de hablar con Stripe
        let payment
        try {
            payment = await Payment.create({
                ...scope(req), sessionId: session._id, tableKey: session.tableKey, tableLabel: session.tableLabel,
                method: "qr", provider: "stripe", status: "pending", currency, amountCents, tipCents, reserved: true,
                clientOpId, createdBy: who(req), deviceId: req.device._id,
                stripe: { via },
                events: [{ type: "created", at: new Date(), note: `${via === "email" ? "Enlace por mail" : "QR"} por ${req.staff.name}` }],
            })
        } catch (error) {
            await TableSession.updateOne({ _id: session._id, pendingCents: { $gte: amountCents } }, { $inc: { pendingCents: -amountCents } })
            if (error?.code === 11000) return res.status(409).json({ code: "DUPLICATE_OPERATION" })
            throw error
        }

        // 3) Sesión de Checkout con el importe del servidor
        const branch = await Branch.findOne({ _id: req.device.branchId, tenantId: req.device.tenantId }).select("name").lean()
        const meta = { paymentId: String(payment._id), tenantId: String(req.device.tenantId), branchId: String(req.device.branchId) }
        const lineItems = [{ quantity: 1, price_data: { currency: currency.toLowerCase(), unit_amount: amountCents, product_data: { name: `Mesa ${session.tableLabel}${branch?.name ? ` · ${branch.name}` : ""}`.slice(0, 120) } } }]
        if (tipCents > 0) lineItems.push({ quantity: 1, price_data: { currency: currency.toLowerCase(), unit_amount: tipCents, product_data: { name: "Propina" } } })
        const front = frontUrl()
        let cs
        try {
            cs = await stripe().checkout.sessions.create({
                mode: "payment", line_items: lineItems, submit_type: "pay", locale: "auto",
                client_reference_id: String(payment._id), metadata: meta,
                payment_intent_data: { metadata: meta, description: `Mesa ${session.tableLabel}` },
                expires_at: Math.floor(Date.now() / 1000) + (via === "email" ? EMAIL_LINK_MINUTES : QR_MINUTES) * 60,
                success_url: `${front}/pago?estado=ok`,
                cancel_url: `${front}/pago?estado=cancelado`,
            }, { idempotencyKey: `qr-${payment._id}` })
        } catch (error) {
            const t = await Payment.findOneAndUpdate({ _id: payment._id, status: "pending" }, { $set: { status: "failed", "stripe.lastError": String(error?.code || "stripe").slice(0, 60) } }, { returnDocument: "after" }).lean()
            if (t) await releaseReservation(t)
            await addEvent(payment._id, "stripe_error", error?.code || error?.type || "error")
            return stripeFail(res, "Stripe crear QR", error)
        }
        // La URL tiene que ser de Stripe (el equipo arma el QR con esto)
        if (typeof cs.url !== "string" || !/^https:\/\/checkout\.stripe\.com\//.test(cs.url)) {
            await stripe().checkout.sessions.expire(cs.id).catch(() => {})
            const t = await Payment.findOneAndUpdate({ _id: payment._id, status: "pending" }, { $set: { status: "failed", "stripe.lastError": "url" } }, { returnDocument: "after" }).lean()
            if (t) await releaseReservation(t)
            return res.status(502).json({ code: "STRIPE_ERROR" })
        }
        const saved = await Payment.findOneAndUpdate(
            { _id: payment._id },
            { $set: { "stripe.checkoutSessionId": cs.id, "stripe.url": cs.url, "stripe.expiresAt": new Date(cs.expires_at * 1000), "stripe.livemode": !!cs.livemode } },
            { returnDocument: "after" }
        ).lean()
        console.info(`Cobro QR · creado · ${payment._id} · mesa ${session.tableLabel} · ${amountCents}+${tipCents} · por ${req.staff.name}`)
        return res.status(201).json({ payment: paymentOut(saved) })
    } catch (error) {
        return fail(res, "Device create QR", error)
    }
})

// ── Estado de un cobro (el equipo lo consulta mientras muestra el QR) ─────────
stripeRouter.get("/device/payments/:paymentId", ...guards, validPayment, async (req, res) => {
    try {
        let p = await findPayment(req)
        if (!p) return res.status(404).json({ code: "NOT_FOUND" })
        p = await refreshFromStripe(p)
        res.set("Cache-Control", "no-store")
        return res.status(200).json({ payment: paymentOut(p) })
    } catch (error) {
        return fail(res, "Device payment status", error)
    }
})

// ── Cancelar un QR que todavía no se pagó (no movió plata: sin clave) ────────
stripeRouter.post("/device/payments/:paymentId/cancel", ...guards, validPayment, async (req, res) => {
    if (!z.strictObject({}).safeParse(req.body || {}).success) return bad(res)
    try {
        const p = await findPayment(req)
        if (!p) return res.status(404).json({ code: "NOT_FOUND" })
        if (p.status !== "pending" || p.provider !== "stripe") return res.status(409).json({ code: "NOT_PENDING", payment: paymentOut(p) })
        if (stripeEnabled() && p.stripe?.checkoutSessionId) {
            try {
                await stripe().checkout.sessions.expire(p.stripe.checkoutSessionId)
            } catch (error) {
                // Si ya se completó (el cliente pagó justo), no se cancela: se trae el estado real
                const now = await refreshFromStripe(p, true)
                if (now.status !== "pending") return res.status(409).json({ code: "NOT_PENDING", payment: paymentOut(now) })
                return stripeFail(res, "Stripe cancelar QR", error)
            }
        }
        const t = await Payment.findOneAndUpdate({ _id: p._id, status: "pending" }, { $set: { status: "cancelled", "stripe.url": null } }, { returnDocument: "after" }).lean()
        if (!t) {
            const now = await Payment.findById(p._id).lean()
            return res.status(409).json({ code: "NOT_PENDING", payment: paymentOut(now) })
        }
        await releaseReservation(t)
        await addEvent(p._id, "cancelled", `QR cancelado por ${req.staff.name}`)
        console.info(`Cobro QR · cancelado · ${p._id} · por ${req.staff.name}`)
        return res.status(200).json({ payment: paymentOut(await Payment.findById(p._id).lean()) })
    } catch (error) {
        return fail(res, "Device cancel QR", error)
    }
})

// ── Devolver (parcial o total) y anular — Caja o dueño, con su clave ─────────
const refundSchema = z.strictObject({
    clientOpId: z.string().regex(UUID),
    amountCents: z.number().int().min(1).max(MAX_CENTS + MAX_TIP_CENTS).optional(), // sin importe = todo lo que queda
    reason: z.enum(REFUND_REASONS),
    note: line(0, 200).optional().default(""),
    pin: pinSchema,
})
stripeRouter.post("/device/payments/:paymentId/refund", ...guards, deskOnly, validPayment, async (req, res) => {
    const parsed = refundSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const p = await findPayment(req)
        if (!p) return res.status(404).json({ code: "NOT_FOUND" })
        if (p.status !== "succeeded") return res.status(409).json({ code: "NOT_REFUNDABLE" })
        if ((p.refunds || []).some((r) => r.clientOpId === parsed.data.clientOpId)) return res.status(200).json({ payment: paymentOut(p), duplicate: true })
        if (!(await staffPin(req, res, parsed.data.pin))) return
        const remaining = p.amountCents + (p.tipCents || 0) - (p.refundedCents || 0)
        if (remaining <= 0) return res.status(409).json({ code: "ALREADY_REFUNDED" })
        const amountCents = parsed.data.amountCents ?? remaining
        const r = await createRefund(p, { amountCents, reason: parsed.data.reason, note: parsed.data.note, clientOpId: parsed.data.clientOpId, by: who(req) })
        if (r.status < 300) console.info(`Devolución · ${p._id} · ${amountCents} · ${parsed.data.reason} · por ${req.staff.name}`)
        return res.status(r.status).json(r.body)
    } catch (error) {
        return fail(res, "Device refund", error)
    }
})

// ── Cobros del día (caja): forma de pago, estado, devoluciones y totales ─────
stripeRouter.get("/device/payments", ...guards, deskOnly, async (req, res) => {
    try {
        const day = await dayRange(req)
        if (!day) return bad(res)
        const { ymd, tz, from, to } = day
        const list = await Payment.find({ ...scope(req), createdAt: { $gte: from, $lt: to } }).sort({ createdAt: -1 }).limit(500).lean()
        const totals = {}
        for (const p of list) {
            if (p.status !== "succeeded") continue
            const t = totals[p.method] || (totals[p.method] = { count: 0, amountCents: 0, tipCents: 0, refundedCents: 0 })
            t.count++
            t.amountCents += p.amountCents
            t.tipCents += p.tipCents || 0
            t.refundedCents += (p.refunds || []).filter((r) => r.status === "succeeded").reduce((n, r) => n + r.amountCents, 0)
        }
        // Propinas que quedaron en la mesa y se cargaron ese día (por forma de pago)
        // Una propina en mesa se carga hasta 24 h después del cierre: solo se miran las ventas
        // cerradas desde 24 h antes del día (usa el índice tenantId+branchId+closedAt; sin esto
        // recorría todo el historial del local en cada actualización de la caja)
        const tipped = await Sale.find({
            ...scope(req), closedAt: { $gte: new Date(from.getTime() - TABLE_TIP_WINDOW_MS), $lt: to },
            tableTips: { $elemMatch: { at: { $gte: from, $lt: to }, voidedAt: null } },
        }).select("tableTips").limit(1000).lean()
        const tableTips = {}
        for (const sale of tipped) {
            for (const t of sale.tableTips) {
                if (t.voidedAt || t.at < from || t.at >= to) continue
                const x = tableTips[t.method] || (tableTips[t.method] = { count: 0, amountCents: 0 })
                x.count++
                x.amountCents += t.amountCents
            }
        }
        res.set("Cache-Control", "no-store")
        return res.status(200).json({ date: ymd, timezone: tz, currency: serverCurrency(), stripe: stripeEnabled(), totals, tableTips, payments: list.map(paymentOut) })
    } catch (error) {
        return fail(res, "Device payments list", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Ventas del día y propina que quedó en la mesa (caja)
// ═════════════════════════════════════════════════════════════════════════════
const validSale = (req, res, next) => (OBJECT_ID.test(req.params.saleId) ? next() : res.status(404).json({ code: "NOT_FOUND" }))
const tipOpen = (sale, now = Date.now()) => now - new Date(sale.closedAt).getTime() < TABLE_TIP_WINDOW_MS
function saleOut(s) {
    const table = (s.tableTips || []).filter((t) => !t.voidedAt).reduce((n, t) => n + t.amountCents, 0)
    return {
        id: String(s._id), tableLabel: s.tableLabel, guests: s.guests ?? null, openedAt: s.openedAt, closedAt: s.closedAt,
        paidCents: s.paidCents, refundedCents: s.refundedCents || 0, discountCents: s.discountCents || 0,
        tipCents: Math.max(0, (s.tipCents || 0) - (s.refundedTipCents || 0)),
        chargeTipCents: Math.max(0, (s.tipCents || 0) - table),  // la que se cargó al cobrar
        tableTipCents: table,                                   // la que quedó en la mesa
        openedBy: s.openedBy?.name ?? "",
        tableTips: (s.tableTips || []).map((t) => ({
            id: String(t._id), amountCents: t.amountCents, method: t.method, at: t.at, by: t.by?.name ?? "",
            voided: !!t.voidedAt, voidedAt: t.voidedAt ?? null, voidedBy: t.voidedBy?.name ?? "",
        })),
        canTip: tipOpen(s), tipUntil: new Date(new Date(s.closedAt).getTime() + TABLE_TIP_WINDOW_MS),
    }
}

// Día del local → rango UTC (el día lo elige la caja; el local y la zona horaria son los del equipo)
async function dayRange(req) {
    const ymd = typeof req.query.date === "string" && YMD.test(req.query.date) ? req.query.date : null
    if (!ymd) return null
    const branch = await Branch.findOne({ _id: req.device.branchId, tenantId: req.device.tenantId }).select("timezone").lean()
    const tz = branch?.timezone || "UTC"
    const [y, m, d] = ymd.split("-").map(Number)
    const next = new Date(Date.UTC(y, m - 1, d + 1)).toISOString().slice(0, 10)
    const from = localToUtc(ymd, "00:00", tz)
    const to = localToUtc(next, "00:00", tz)
    return from && to ? { ymd, tz, from, to } : null
}

// ── Mesas cerradas del día (para cargar la propina que quedó en la mesa) ─────
stripeRouter.get("/device/sales", ...guards, deskOnly, async (req, res) => {
    try {
        const day = await dayRange(req)
        if (!day) return bad(res)
        const list = await Sale.find({ ...scope(req), closedAt: { $gte: day.from, $lt: day.to } })
            .select("tableLabel guests openedAt closedAt paidCents refundedCents discountCents tipCents refundedTipCents tableTips openedBy")
            .sort({ closedAt: -1 }).limit(500).lean()
        res.set("Cache-Control", "no-store")
        return res.status(200).json({ date: day.ymd, currency: serverCurrency(), sales: list.map(saleOut) })
    } catch (error) {
        return fail(res, "Device sales list", error)
    }
})

// ── Detalle de una mesa ya cobrada (para revisar qué se cobró) ───────────────
// Por venta (?sale=) o por la cuenta de un cobro (?session=). Siempre del local
// del equipo. Las comandas se guardan 30 días después del cierre: mientras
// existan se muestran tal cual se enviaron (con anulaciones y cambios de precio);
// después queda el resumen por plato que guarda la venta para siempre.
// Solo lectura y solo Caja o dueño (deskOnly): no muestra datos de clientes.
const detailLine = (l) => {
    const voidedQty = l.voided ? l.qty : (l.voidedQty || 0)
    return {
        name: l.name, qty: l.qty, activeQty: Math.max(0, l.qty - voidedQty), unitCents: l.unitCents,
        totalCents: l.unitCents * Math.max(0, l.qty - voidedQty), kind: l.kind || "item",
        options: (l.options || []).map((op) => op.name).filter(Boolean), note: l.note || "",
        setName: l.setRef?.setName ?? null, setStep: l.setRef?.stepName ?? null,
        voids: ((l.voids || []).length ? l.voids : l.voided ? [l.voided] : []).map((v) => ({ qty: v.qty ?? l.qty, reason: v.reason ?? "", by: v.by?.name ?? "", at: v.at ?? null })),
        priceChanges: (l.priceChanges || []).map((c) => ({ fromCents: c.fromCents, toCents: c.toCents, reason: c.reason ?? "", by: c.by?.name ?? "", at: c.at })),
        moved: (l.moves || []).reduce((n, m) => n + (m.qty || 0), 0),
        movedFrom: l.movedFrom?.tableLabel ?? null,
    }
}
stripeRouter.get("/device/sales/detail", ...guards, deskOnly, async (req, res) => {
    const { sale: saleId, session: sessionId } = req.query
    const byId = typeof saleId === "string" && OBJECT_ID.test(saleId)
    const bySession = typeof sessionId === "string" && OBJECT_ID.test(sessionId)
    if (byId === bySession) return bad(res) // uno y solo uno
    try {
        const sale = await Sale.findOne({ ...scope(req), ...(byId ? { _id: saleId } : { sessionId }) }).lean()
        if (!sale) return res.status(404).json({ code: "NOT_FOUND" })
        const [orders, people] = await Promise.all([
            Order.find({ ...scope(req), sessionId: sale.sessionId }).sort({ createdAt: 1 }).limit(200).lean(),
            Employee.find({ tenantId: req.device.tenantId, _id: { $in: [sale.closedBy, ...(sale.payments || []).map((x) => x.byId)].filter(Boolean) } }).select("name").lean(),
        ])
        const name = new Map(people.map((e) => [String(e._id), e.name]))
        res.set("Cache-Control", "no-store")
        return res.status(200).json({
            currency: serverCurrency(),
            sale: {
                ...saleOut(sale),
                grossCents: (sale.totalCents || 0) + (sale.discountCents || 0),
                totalCents: sale.totalCents, voidedCents: sale.voidedCents || 0,
                discountLabel: sale.discount?.label ?? null,
                closedBy: name.get(String(sale.closedBy)) ?? "",
                payments: (sale.payments || []).map((x) => ({ method: x.method, amountCents: x.amountCents, tipCents: x.tipCents || 0, at: x.at, by: name.get(String(x.byId)) ?? "" })),
                refunds: (sale.refunds || []).map((r) => ({ method: r.method, amountCents: r.amountCents, tipPartCents: r.tipPartCents || 0, reason: r.reason ?? "", at: r.at })),
                items: (sale.items || []).map((i) => ({ name: i.name, qty: i.qty, totalCents: i.totalCents, kind: i.kind || "item" })),
            },
            orders: orders.map((o, i) => ({
                n: i + 1, sentAt: o.createdAt, sentBy: o.sentBy?.name ?? "", movedFrom: o.movedFrom?.tableLabel ?? null,
                lines: o.lines.map(detailLine),
                reprints: (o.reprints || []).length,
            })),
            ordersExpired: orders.length === 0,
        })
    } catch (error) {
        return fail(res, "Device sale detail", error)
    }
})

// ── Cargar la propina que quedó en la mesa — Caja o dueño, con su clave ──────
const tableTipSchema = z.strictObject({
    clientOpId: z.string().regex(UUID),
    amountCents: z.number().int().min(1).max(MAX_TIP_CENTS),
    method: z.enum(["cash", "card"]),
    pin: pinSchema,
})
stripeRouter.post("/device/sales/:saleId/tips", ...guards, deskOnly, validSale, async (req, res) => {
    const parsed = tableTipSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    const { clientOpId, amountCents, method, pin } = parsed.data
    try {
        // La venta se busca SIEMPRE con el local del equipo: la de otro local da 404
        const sale = await Sale.findOne({ _id: req.params.saleId, ...scope(req) }).select("closedAt tableTips tableLabel").lean()
        if (!sale) return res.status(404).json({ code: "NOT_FOUND" })
        // Reintento de la misma carga (se cortó la wifi): no suma dos veces
        if ((sale.tableTips || []).some((t) => t.clientOpId === clientOpId)) {
            return res.status(200).json({ sale: saleOut(await Sale.findById(sale._id).lean()), duplicate: true })
        }
        if (!tipOpen(sale)) return res.status(409).json({ code: "TIP_WINDOW_CLOSED" })
        if ((sale.tableTips || []).length >= MAX_TABLE_TIPS) return res.status(409).json({ code: "TIP_LIMIT" })
        if (!(await staffPin(req, res, pin))) return

        // Atómico: dentro de las 24 h, sin repetir la operación y sin pasar el límite de renglones
        const now = new Date()
        const updated = await Sale.findOneAndUpdate(
            {
                _id: sale._id, ...scope(req), closedAt: { $gt: new Date(now.getTime() - TABLE_TIP_WINDOW_MS) },
                "tableTips.clientOpId": { $ne: clientOpId }, [`tableTips.${MAX_TABLE_TIPS - 1}`]: { $exists: false },
            },
            { $push: { tableTips: { amountCents, method, at: now, by: who(req), clientOpId } }, $inc: { tipCents: amountCents } },
            { returnDocument: "after" }
        ).lean()
        if (!updated) {
            const cur = await Sale.findById(sale._id).lean()
            if ((cur?.tableTips || []).some((t) => t.clientOpId === clientOpId)) return res.status(200).json({ sale: saleOut(cur), duplicate: true })
            return res.status(409).json({ code: cur && !tipOpen(cur) ? "TIP_WINDOW_CLOSED" : "TIP_LIMIT" })
        }
        console.info(`Propina en mesa · venta ${sale._id} · mesa ${sale.tableLabel} · ${amountCents} ${method} · por ${req.staff.name}`)
        return res.status(201).json({ sale: saleOut(updated) })
    } catch (error) {
        return fail(res, "Device table tip", error)
    }
})

// ── Anular una propina cargada por error (dentro de las 24 h) ────────────────
stripeRouter.post("/device/sales/:saleId/tips/:tipId/void", ...guards, deskOnly, validSale, async (req, res) => {
    if (!OBJECT_ID.test(req.params.tipId)) return res.status(404).json({ code: "NOT_FOUND" })
    const parsed = z.strictObject({ pin: pinSchema }).safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const sale = await Sale.findOne({ _id: req.params.saleId, ...scope(req) }).select("closedAt tableTips tableLabel").lean()
        const tip = sale?.tableTips?.find((t) => String(t._id) === req.params.tipId)
        if (!tip) return res.status(404).json({ code: "NOT_FOUND" })
        if (tip.voidedAt) return res.status(200).json({ sale: saleOut(await Sale.findById(sale._id).lean()), duplicate: true })
        if (!tipOpen(sale)) return res.status(409).json({ code: "TIP_WINDOW_CLOSED" })
        if (!(await staffPin(req, res, parsed.data.pin))) return

        const now = new Date()
        // Una sola vez: el renglón tiene que seguir sin anular y con el mismo importe
        const updated = await Sale.findOneAndUpdate(
            {
                _id: sale._id, ...scope(req), closedAt: { $gt: new Date(now.getTime() - TABLE_TIP_WINDOW_MS) },
                tipCents: { $gte: tip.amountCents },
                tableTips: { $elemMatch: { _id: tip._id, voidedAt: null, amountCents: tip.amountCents } },
            },
            { $set: { "tableTips.$.voidedAt": now, "tableTips.$.voidedBy": who(req) }, $inc: { tipCents: -tip.amountCents } },
            { returnDocument: "after" }
        ).lean()
        if (!updated) {
            const cur = await Sale.findById(sale._id).lean()
            if (cur?.tableTips?.find((t) => String(t._id) === req.params.tipId)?.voidedAt) return res.status(200).json({ sale: saleOut(cur), duplicate: true })
            return res.status(409).json({ code: "TIP_WINDOW_CLOSED" })
        }
        console.info(`Propina en mesa · anulada · venta ${sale._id} · mesa ${sale.tableLabel} · ${tip.amountCents} · por ${req.staff.name}`)
        return res.status(200).json({ sale: saleOut(updated) })
    } catch (error) {
        return fail(res, "Device void table tip", error)
    }
})

// Cobros de una mesa abierta (para la pestaña Cobrar)
stripeRouter.get("/device/tables/:tableKey/payments", ...guards, validTable, async (req, res) => {
    try {
        const session = await TableSession.findOne({ ...scope(req), tableKey: req.params.tableKey, status: "open" }).select("_id pendingCents").lean()
        if (!session) return res.status(200).json({ payments: [] })
        if (session.pendingCents) await reconcileSession(session._id)
        const list = await Payment.find({ ...scope(req), sessionId: session._id }).sort({ createdAt: 1 }).limit(100).lean()
        res.set("Cache-Control", "no-store")
        return res.status(200).json({ payments: list.map(paymentOut), stripe: stripeEnabled() })
    } catch (error) {
        return fail(res, "Device table payments", error)
    }
})

module.exports = stripeRouter
module.exports.webhook = webhook
module.exports.reconcileSession = reconcileSession
module.exports.paymentOut = paymentOut
module.exports.stripeEnabled = stripeEnabled
module.exports.addEvent = addEvent
module.exports.pendingIs = pendingIs
module.exports.dueOf = dueOf