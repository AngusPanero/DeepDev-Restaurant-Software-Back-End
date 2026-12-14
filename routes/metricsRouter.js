// ─────────────────────────────────────────────────────────────────────────────
// Métricas del panel del DUEÑO (rol "admin"). Front: /admin → Métricas.
//
//   GET /admin/metrics?from=AAAA-MM-DD&to=AAAA-MM-DD&branch=<id>|all
//
// Todo sale de las ventas cerradas (Sale), de los cobros y de las reservas: el
// servidor agrega en Mongo y devuelve números ya calculados. El front no manda
// importes ni decide nada: solo el rango de días y el local.
//
//   Ventas netas = lo cobrado − lo devuelto después (sin propina).
//   Propinas     = las cargadas al cobrar + las que quedaron en la mesa − devueltas.
//   Las fechas son días del local (su zona horaria), no del navegador.
//
//   Pedidos online: sus ventas (canal retiro / envío) se separan de las de sala.
//   "kpi" y los bloques de mesas (mesas, comensales, tiempo, personal, mapa de
//   calor) son SOLO sala; las ventas online van en "online" (cobrado, devuelto,
//   rechazados y anulados por motivo, tiempo de respuesta, retiro / envío…) y en
//   el total. Platos, categorías, formas de pago y locales suman los dos canales
//   (en formas de pago lo online aparece aparte, no como datáfono). Si el
//   restaurante no tiene el módulo de pedidos online (o no existe el modelo),
//   "online" es null y todo queda como antes.
//
// Seguridad: ownerGuards (token verificado + rol admin + dueño activo), solo
// lectura, restaurante SIEMPRE del token, el local se valida contra la base,
// rango máximo de 366 días, límite de pedidos por usuario, errores genéricos.
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const mongoose = require("mongoose")
const { rateLimit } = require("express-rate-limit")
const metricsRouter = express.Router()

const Branch = require("../models/BranchSchema")
const Sale = require("../models/SaleSchema")
const Reservation = require("../models/ReservationSchema")
const Customer = require("../models/CustomerSchema")
const { MenuItem, MenuCategory } = require("../models/MenuItemSchema")
const { serverCurrency } = require("../models/TenantSchema")
const { clientKey } = require("../middleware/rateLimitMiddleware")
const { ownerGuards } = require("../middleware/ownerGuard")
const { localToUtc } = require("./reservationRouter")
// Pedidos online: archivo propio (puede no estar en un cliente sin ese módulo)
let OnlineOrder = null
try { ({ OnlineOrder } = require("../models/OnlineOrderSchema")) } catch { OnlineOrder = null }

const YMD = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/
const OBJECT_ID = /^[a-f0-9]{24}$/i
const DAY_MS = 86_400_000
const MAX_DAYS = 366
const MAX_ITEMS = 600

// Leer métricas es caro (varias agregaciones): 30 por minuto por dueño
const metricsLimiter = rateLimit({
    windowMs: 60_000, limit: 30, standardHeaders: "draft-8", legacyHeaders: false,
    keyGenerator: (req) => (req.user?.uid ? `u:${req.user.uid}` : clientKey(req)),
    message: { code: "TOO_MANY_REQUESTS" },
})

// ─── Fechas ───────────────────────────────────────────────────────────────────
const ymdOf = (d) => d.toISOString().slice(0, 10)
const addDays = (ymd, n) => {
    const [y, m, d] = ymd.split("-").map(Number)
    return ymdOf(new Date(Date.UTC(y, m - 1, d + n)))
}
const daysBetween = (a, b) => Math.round((Date.parse(`${b}T00:00:00Z`) - Date.parse(`${a}T00:00:00Z`)) / DAY_MS)
const validYmd = (v) => typeof v === "string" && YMD.test(v) && ymdOf(new Date(`${v}T00:00:00Z`)) === v
const todayIn = (tz) => {
    const p = new Intl.DateTimeFormat("en-CA", { timeZone: tz, year: "numeric", month: "2-digit", day: "2-digit" }).formatToParts(new Date())
    const g = (t) => p.find((x) => x.type === t)?.value
    return `${g("year")}-${g("month")}-${g("day")}`
}

// ─── Agregaciones ─────────────────────────────────────────────────────────────
// Importes por venta (expresiones de Mongo, reutilizadas en todas las etapas)
const NET = { $subtract: ["$paidCents", { $ifNull: ["$refundedCents", 0] }] }
const TIPS = { $subtract: [{ $ifNull: ["$tipCents", 0] }, { $ifNull: ["$refundedTipCents", 0] }] }
const MINUTES = { $divide: [{ $subtract: ["$closedAt", "$openedAt"] }, 60_000] }
// Venta de un pedido online (retiro / envío). Las de sala no tienen canal o dicen "sala"
const IS_ONLINE = { $in: [{ $ifNull: ["$channel", "sala"] }, ["retiro", "delivery"]] }
const ONLY_SALA = { $match: { channel: { $nin: ["retiro", "delivery"] } } }
const ONLY_ONLINE = { $match: { channel: { $in: ["retiro", "delivery"] } } }
const totals = () => ({
    tickets: { $sum: 1 },
    netCents: { $sum: NET },
    grossCents: { $sum: { $add: ["$totalCents", { $ifNull: ["$discountCents", 0] }] } }, // antes del descuento del club
    tipsCents: { $sum: TIPS },
    guests: { $sum: { $ifNull: ["$guests", 0] } },
    discountCents: { $sum: { $ifNull: ["$discountCents", 0] } },
    discountTickets: { $sum: { $cond: [{ $gt: [{ $ifNull: ["$discountCents", 0] }, 0] }, 1, 0] } },
    voidedCents: { $sum: { $ifNull: ["$voidedCents", 0] } },
    refundedCents: { $sum: { $ifNull: ["$refundedCents", 0] } },
    minutes: { $sum: MINUTES },
    clubTickets: { $sum: { $cond: [{ $ifNull: ["$club.customerId", false] }, 1, 0] } },
    clubNetCents: { $sum: { $cond: [{ $ifNull: ["$club.customerId", false] }, NET, 0] } },
})

// Tramo de un valor: 0 = menor que el primer límite, 1 = entre el 1.º y el 2.º… (como $bucket, pero sin depender de él)
const bucket = (value, limits) => ({
    $switch: { branches: limits.map((l, i) => ({ case: { $lt: [value, l] }, then: i })), default: limits.length },
})

function salesMatch({ tenantId, branchId, from, to }) {
    const m = { tenantId, closedAt: { $gte: from, $lt: to } }
    if (branchId) m.branchId = branchId
    return m
}

// Una sola ida a la base para todo lo de ventas ($facet)
function salesPipeline(range, tz) {
    return [
        { $match: salesMatch(range) },
        {
            $facet: {
                // _id false = sala, true = online
                kpi: [{ $group: { _id: IS_ONLINE, ...totals() } }],
                byDay: [
                    {
                        $group: {
                            _id: { $dateToString: { format: "%Y-%m-%d", date: "$closedAt", timezone: tz } },
                            tickets: { $sum: { $cond: [IS_ONLINE, 0, 1] } }, netCents: { $sum: { $cond: [IS_ONLINE, 0, NET] } },
                            tipsCents: { $sum: { $cond: [IS_ONLINE, 0, TIPS] } }, guests: { $sum: { $cond: [IS_ONLINE, 0, { $ifNull: ["$guests", 0] }] } },
                            onlineOrders: { $sum: { $cond: [IS_ONLINE, 1, 0] } }, onlineCents: { $sum: { $cond: [IS_ONLINE, NET, 0] } },
                        },
                    },
                    { $sort: { _id: 1 } },
                ],
                // Cuándo llega la gente: día de la semana (1 = lunes) × hora de apertura de la mesa (solo sala)
                heat: [
                    ONLY_SALA,
                    { $group: { _id: { d: { $isoDayOfWeek: { date: "$openedAt", timezone: tz } }, h: { $hour: { date: "$openedAt", timezone: tz } } }, tickets: { $sum: 1 }, netCents: { $sum: NET }, guests: { $sum: { $ifNull: ["$guests", 0] } } } },
                ],
                // Lo cobrado online va como "online" (Stripe en la web), no como datáfono
                methods: [
                    { $unwind: "$payments" },
                    { $group: { _id: { $cond: [IS_ONLINE, "online", "$payments.method"] }, count: { $sum: 1 }, amountCents: { $sum: "$payments.amountCents" }, tipCents: { $sum: { $ifNull: ["$payments.tipCents", 0] } } } },
                ],
                tableTips: [
                    { $unwind: "$tableTips" },
                    { $match: { "tableTips.voidedAt": null } },
                    { $group: { _id: "$tableTips.method", count: { $sum: 1 }, amountCents: { $sum: "$tableTips.amountCents" } } },
                ],
                // Propinas en mesa ANULADAS por caja (para que el dueño las vea: anular una real es la forma de quedarse con el efectivo)
                tableTipVoids: [
                    { $unwind: "$tableTips" },
                    { $match: { "tableTips.voidedAt": { $ne: null } } },
                    { $group: { _id: { $ifNull: ["$tableTips.voidedBy.name", "—"] }, count: { $sum: 1 }, amountCents: { $sum: "$tableTips.amountCents" } } },
                    { $sort: { amountCents: -1 } },
                    { $limit: 50 },
                ],
                refunds: [
                    ONLY_SALA,
                    { $unwind: "$refunds" },
                    { $group: { _id: "$refunds.reason", count: { $sum: 1 }, amountCents: { $sum: { $ifNull: ["$refunds.amountCents", 0] } } } },
                ],
                items: [
                    { $unwind: "$items" },
                    { $group: { _id: { kind: { $ifNull: ["$items.kind", "item"] }, itemId: "$items.itemId", name: "$items.name" }, qty: { $sum: "$items.qty" }, totalCents: { $sum: "$items.totalCents" }, tickets: { $sum: 1 } } },
                    { $sort: { totalCents: -1 } },
                    { $limit: MAX_ITEMS },
                ],
                staff: [
                    ONLY_SALA,
                    { $group: { _id: { $ifNull: ["$openedBy.id", null] }, name: { $last: "$openedBy.name" }, ...totals() } },
                    { $sort: { netCents: -1 } },
                    { $limit: 100 },
                ],
                branches: [
                    {
                        $group: {
                            _id: "$branchId", tickets: { $sum: { $cond: [IS_ONLINE, 0, 1] } }, netCents: { $sum: NET }, tipsCents: { $sum: TIPS }, guests: { $sum: { $ifNull: ["$guests", 0] } },
                            onlineOrders: { $sum: { $cond: [IS_ONLINE, 1, 0] } }, onlineCents: { $sum: { $cond: [IS_ONLINE, NET, 0] } },
                        },
                    },
                ],
                duration: [
                    ONLY_SALA,
                    { $group: { _id: bucket(MINUTES, [30, 60, 90, 120, 180]), tickets: { $sum: 1 }, netCents: { $sum: NET } } },
                    { $sort: { _id: 1 } },
                ],
                party: [
                    ONLY_SALA,
                    { $group: { _id: bucket({ $ifNull: ["$guests", 0] }, [1, 2, 3, 5, 7]), tickets: { $sum: 1 }, netCents: { $sum: NET } } },
                    { $sort: { _id: 1 } },
                ],
                discounts: [
                    ONLY_SALA,
                    { $match: { discountCents: { $gt: 0 } } },
                    { $group: { _id: { $ifNull: ["$discount.kind", "otro"] }, count: { $sum: 1 }, amountCents: { $sum: "$discountCents" } } },
                ],
                channels: [
                    { $group: { _id: { $ifNull: ["$channel", "sala"] }, tickets: { $sum: 1 }, netCents: { $sum: NET } } },
                ],
                // Devoluciones de pedidos online ya cobrados (desde Cobros en caja)
                onlineRefunds: [
                    ONLY_ONLINE,
                    { $unwind: "$refunds" },
                    { $group: { _id: "$refunds.reason", count: { $sum: 1 }, amountCents: { $sum: { $ifNull: ["$refunds.amountCents", 0] } } } },
                ],
                // Descuentos del club usados en pedidos online
                onlineDiscounts: [
                    ONLY_ONLINE,
                    { $match: { discountCents: { $gt: 0 } } },
                    { $group: { _id: { $ifNull: ["$discount.kind", "otro"] }, count: { $sum: 1 }, amountCents: { $sum: "$discountCents" } } },
                ],
            },
        },
    ]
}
// Período anterior: solo los totales, para comparar
const kpiPipeline = (range) => [{ $match: salesMatch(range) }, { $group: { _id: IS_ONLINE, ...totals() } }]

// ─── Pedidos online (lo que pasó con cada pedido pagado, se haya cobrado o no) ─
// Por fecha del pedido. "draft" / "cancelled" = el cliente no terminó de pagar.
const ACCEPTED = ["accepted", "ready", "completed"]
const CLOSED_UNPAID = ["rejected", "expired"]
function onlinePipeline({ tenantId, branchId, from, to }) {
    const m = { tenantId, createdAt: { $gte: from, $lt: to } }
    if (branchId) m.branchId = branchId
    return [
        { $match: m },
        {
            $facet: {
                status: [{ $group: { _id: "$status", count: { $sum: 1 }, totalCents: { $sum: "$totalCents" } } }],
                // Rechazados por el local y vencidos sin respuesta: por motivo (no se cobraron)
                reasons: [
                    { $match: { status: { $in: CLOSED_UNPAID } } },
                    { $group: { _id: { $ifNull: ["$decision.reasonCode", "otro"] }, count: { $sum: 1 }, totalCents: { $sum: "$totalCents" } } },
                    { $sort: { count: -1 } },
                ],
                channels: [
                    { $match: { status: { $in: ACCEPTED } } },
                    { $group: { _id: "$channel", count: { $sum: 1 }, totalCents: { $sum: "$totalCents" }, feeCents: { $sum: { $ifNull: ["$deliveryFeeCents", 0] } } } },
                ],
                // Cuánto tarda la caja en responder (aceptar o rechazar a mano)
                response: [
                    { $match: { "decision.at": { $ne: null }, "stripe.authorizedAt": { $ne: null }, "decision.by.id": { $ne: null } } },
                    { $group: { _id: null, count: { $sum: 1 }, ms: { $sum: { $subtract: ["$decision.at", "$stripe.authorizedAt"] } } } },
                ],
                // Qué productos faltaron (rechazos por falta de stock)
                missing: [
                    { $match: { status: { $in: CLOSED_UNPAID }, "decision.reasonCode": "sin_stock" } },
                    { $unwind: "$decision.unavailable" },
                    { $group: { _id: "$decision.unavailable.name", count: { $sum: 1 } } },
                    { $sort: { count: -1 } },
                    { $limit: 10 },
                ],
                // Quién respondió los pedidos (aceptados y rechazados a mano)
                staff: [
                    { $match: { "decision.by.id": { $ne: null }, status: { $in: [...ACCEPTED, ...CLOSED_UNPAID] } } },
                    { $group: { _id: "$decision.by.id", name: { $last: "$decision.by.name" }, accepted: { $sum: { $cond: [{ $in: ["$status", ACCEPTED] }, 1, 0] } }, rejected: { $sum: { $cond: [{ $in: ["$status", ACCEPTED] }, 0, 1] } } } },
                    { $sort: { accepted: -1 } },
                    { $limit: 30 },
                ],
            },
        },
    ]
}
const ONLINE_REASONS = ["sin_stock", "cerrado", "demora", "direccion", "otro", "sin_respuesta", "pago"]

function reservationsPipeline({ tenantId, branchId, from, to }) {
    const m = { tenantId, startAt: { $gte: from, $lt: to } }
    if (branchId) m.branchId = branchId
    return [{ $match: m }, { $group: { _id: "$status", count: { $sum: 1 }, guests: { $sum: "$guests" } } }]
}

// ─── Armado de la respuesta (sin acceso a la base: se prueba solo) ───────────
const ZERO = { tickets: 0, netCents: 0, grossCents: 0, tipsCents: 0, guests: 0, discountCents: 0, discountTickets: 0, voidedCents: 0, refundedCents: 0, minutes: 0, clubTickets: 0, clubNetCents: 0 }
function kpiOut(raw) {
    const k = { ...ZERO, ...(raw || {}) }
    delete k._id
    const per = (a, b) => (b > 0 ? Math.round(a / b) : 0)
    return {
        tickets: k.tickets, netCents: k.netCents, grossCents: k.grossCents, tipsCents: k.tipsCents, guests: k.guests,
        avgTicketCents: per(k.netCents, k.tickets), perGuestCents: per(k.netCents, k.guests), guestsPerTable: k.tickets ? Math.round((k.guests / k.tickets) * 10) / 10 : 0,
        tipRate: k.netCents > 0 ? Math.round((k.tipsCents / k.netCents) * 1000) / 10 : 0, // % sobre las ventas
        discountCents: k.discountCents, discountTickets: k.discountTickets, voidedCents: k.voidedCents, refundedCents: k.refundedCents,
        avgMinutes: per(k.minutes, k.tickets),
        clubTickets: k.clubTickets, clubNetCents: k.clubNetCents,
    }
}

// Rellena los días sin ventas para que el gráfico no salte
function fillDays(rows, fromYmd, toYmd) {
    const by = new Map(rows.map((r) => [r._id, r]))
    const out = []
    for (let d = fromYmd; d <= toYmd; d = addDays(d, 1)) {
        const r = by.get(d)
        out.push({ date: d, tickets: r?.tickets || 0, netCents: r?.netCents || 0, tipsCents: r?.tipsCents || 0, guests: r?.guests || 0, onlineOrders: r?.onlineOrders || 0, onlineCents: r?.onlineCents || 0 })
    }
    return out
}

function heatOut(rows) {
    // 7 filas (lunes a domingo) × 24 horas
    const grid = Array.from({ length: 7 }, () => Array.from({ length: 24 }, () => ({ tickets: 0, netCents: 0, guests: 0 })))
    for (const r of rows) {
        const d = Number(r._id?.d), h = Number(r._id?.h)
        if (d >= 1 && d <= 7 && h >= 0 && h <= 23) grid[d - 1][h] = { tickets: r.tickets, netCents: r.netCents, guests: r.guests }
    }
    return grid
}

const BUCKET_LABELS = {
    duration: ["< 30 min", "30–60 min", "60–90 min", "90–120 min", "2–3 h", "+ 3 h"],
    party: ["Sin dato", "1", "2", "3–4", "5–6", "7+"],
}
const bucketsOut = (rows, kind) => rows.map((r) => ({ key: String(r._id), label: BUCKET_LABELS[kind][r._id] ?? String(r._id), tickets: r.tickets, netCents: r.netCents }))

// Separa la agrupación por canal (_id false = sala, true = online)
const pick = (rows, online) => (rows || []).find((r) => r._id === online)
function onlineOut(o, salesOnline, prevSalesOnline, f) {
    if (!o) return null
    const st = Object.fromEntries((o.status || []).map((r) => [r._id, r]))
    const n = (k) => st[k]?.count || 0
    const cents = (k) => st[k]?.totalCents || 0
    const accepted = ACCEPTED.reduce((a, k) => a + n(k), 0)
    const rejected = n("rejected"), expired = n("expired"), review = n("review")
    const waiting = n("pending") + n("accepting") + n("rejecting")
    const answered = accepted + rejected + expired
    const resp = o.response?.[0]
    const k = kpiOut(salesOnline)
    const pk = kpiOut(prevSalesOnline)
    return {
        // Lo cobrado (de las ventas, igual que la sala): neto = cobrado − devuelto
        netCents: k.netCents, chargedCents: k.netCents + k.refundedCents, refundedCents: k.refundedCents, orders: k.tickets, avgTicketCents: k.avgTicketCents,
        discountCents: k.discountCents, prevNetCents: pk.netCents, prevOrders: pk.tickets,
        // Embudo (por fecha del pedido)
        received: answered + review + waiting, accepted, rejected, expired, review, waiting,
        abandoned: n("draft") + n("cancelled"),
        notChargedCents: CLOSED_UNPAID.reduce((a, s) => a + cents(s), 0) + cents("review"),
        acceptRate: answered ? Math.round((accepted / answered) * 1000) / 10 : 0,
        avgResponseSec: resp?.count ? Math.round(resp.ms / resp.count / 1000) : null,
        reasons: (o.reasons || []).map((r) => ({ reason: ONLINE_REASONS.includes(r._id) ? r._id : "otro", count: r.count, totalCents: r.totalCents })),
        channels: (o.channels || []).map((r) => ({ channel: r._id === "delivery" ? "delivery" : "retiro", count: r.count, totalCents: r.totalCents, feeCents: r.feeCents })),
        missing: (o.missing || []).filter((r) => r._id).map((r) => ({ name: String(r._id), count: r.count })),
        staff: (o.staff || []).map((r) => ({ name: r.name || "—", accepted: r.accepted, rejected: r.rejected })),
        refunds: (f.onlineRefunds || []).map((r) => ({ reason: r._id || "otro", count: r.count, amountCents: r.amountCents })),
        discounts: (f.onlineDiscounts || []).map((r) => ({ kind: r._id, count: r.count, amountCents: r.amountCents })),
    }
}

function shape({ facet, prev, reservations, categories, branchNames, newMembers, fromYmd, toYmd, prevFrom, prevTo, tz, branch, club, online }) {
    const f = facet || {}
    const tableTips = Object.fromEntries((f.tableTips || []).map((r) => [r._id, { count: r.count, amountCents: r.amountCents }]))
    const methods = (f.methods || []).map((r) => ({ method: r._id, count: r.count, amountCents: r.amountCents, tipCents: r.tipCents, tableTipCents: tableTips[r._id]?.amountCents || 0 }))
    // Una propina en mesa con tarjeta sin cobros de tarjeta en el período: igual aparece
    for (const m of Object.keys(tableTips)) if (!methods.some((x) => x.method === m)) methods.push({ method: m, count: 0, amountCents: 0, tipCents: 0, tableTipCents: tableTips[m].amountCents })

    const items = (f.items || []).map((r) => ({
        kind: r._id.kind, id: r._id.itemId ? String(r._id.itemId) : null, name: r._id.name || "—",
        qty: r.qty, totalCents: r.totalCents, tickets: r.tickets,
        category: r._id.kind === "set" ? "Menús" : categories.get(String(r._id.itemId)) || "Sin categoría",
    }))
    const byCategory = new Map()
    for (const i of items) {
        const c = byCategory.get(i.category) || { name: i.category, qty: 0, totalCents: 0 }
        c.qty += i.qty
        c.totalCents += i.totalCents
        byCategory.set(i.category, c)
    }

    const resv = Object.fromEntries((reservations || []).map((r) => [r._id, { count: r.count, guests: r.guests }]))
    return {
        currency: serverCurrency(), timezone: tz, branch: branch ? String(branch) : "all",
        range: { from: fromYmd, to: toYmd, days: daysBetween(fromYmd, toYmd) + 1 },
        previous: { from: prevFrom, to: prevTo },
        kpi: kpiOut(pick(f.kpi, false)),      // solo sala
        prevKpi: kpiOut(pick(prev, false)),
        // Sala + online (lo que entró al restaurante)
        total: { netCents: kpiOut(pick(f.kpi, false)).netCents + kpiOut(pick(f.kpi, true)).netCents, prevNetCents: kpiOut(pick(prev, false)).netCents + kpiOut(pick(prev, true)).netCents },
        online: online ? onlineOut(online, pick(f.kpi, true), pick(prev, true), f) : null,
        byDay: fillDays(f.byDay || [], fromYmd, toYmd),
        heat: heatOut(f.heat || []),
        methods,
        tips: {
            chargeCents: methods.reduce((n, m) => n + m.tipCents, 0),
            tableCents: Object.values(tableTips).reduce((n, t) => n + t.amountCents, 0),
            tableCount: Object.values(tableTips).reduce((n, t) => n + t.count, 0),
            voidedCents: (f.tableTipVoids || []).reduce((n, v) => n + v.amountCents, 0),
            voidedCount: (f.tableTipVoids || []).reduce((n, v) => n + v.count, 0),
            voidedBy: (f.tableTipVoids || []).map((v) => ({ name: v._id, count: v.count, amountCents: v.amountCents })),
        },
        refunds: (f.refunds || []).map((r) => ({ reason: r._id || "otro", count: r.count, amountCents: r.amountCents })),
        items,
        categories: [...byCategory.values()].sort((a, b) => b.totalCents - a.totalCents),
        staff: (f.staff || []).map((r) => ({ id: r._id ? String(r._id) : null, name: r._id ? r.name || "—" : "Sin dato", ...kpiOut(r) })),
        branches: (f.branches || []).map((r) => ({ id: String(r._id), name: branchNames.get(String(r._id)) || "Local", tickets: r.tickets, netCents: r.netCents, tipsCents: r.tipsCents, guests: r.guests, onlineOrders: r.onlineOrders || 0, onlineCents: r.onlineCents || 0 }))
            .sort((a, b) => b.netCents - a.netCents),
        duration: bucketsOut(f.duration || [], "duration"),
        party: bucketsOut(f.party || [], "party"),
        discounts: (f.discounts || []).map((r) => ({ kind: r._id, count: r.count, amountCents: r.amountCents })),
        channels: (f.channels || []).map((r) => ({ channel: r._id, tickets: r.tickets, netCents: r.netCents })),
        reservations: {
            total: Object.values(resv).reduce((n, r) => n + r.count, 0),
            seated: resv.sentada?.count || 0, noShow: resv.no_vino?.count || 0, cancelled: resv.cancelada?.count || 0, pending: resv.confirmada?.count || 0,
            guests: Object.entries(resv).filter(([k]) => k !== "cancelada").reduce((n, [, r]) => n + r.guests, 0),
        },
        club: club ? { newMembers } : null,
    }
}

// ─── Ruta ─────────────────────────────────────────────────────────────────────
metricsRouter.get("/admin/metrics", ...ownerGuards, metricsLimiter, async (req, res) => {
    res.set("Cache-Control", "no-store")
    const { from, to, branch } = req.query
    // Solo strings con el formato justo: nada del query llega crudo a Mongo
    if (!validYmd(from) || !validYmd(to) || from > to) return res.status(400).json({ code: "VALIDATION_ERROR" })
    if (daysBetween(from, to) + 1 > MAX_DAYS) return res.status(400).json({ code: "RANGE_TOO_LONG", maxDays: MAX_DAYS })
    if (branch !== undefined && branch !== "all" && !(typeof branch === "string" && OBJECT_ID.test(branch))) return res.status(400).json({ code: "VALIDATION_ERROR" })

    try {
        const tenantId = new mongoose.Types.ObjectId(String(req.tenant.tenantId))
        const branches = await Branch.find({ tenantId }).select("name timezone status").sort({ createdAt: 1 }).limit(40).lean()
        if (!branches.length) return res.status(200).json({ empty: true })
        // El local tiene que ser de ESTE restaurante (el de otro da 404)
        const picked = branch && branch !== "all" ? branches.find((b) => String(b._id) === branch) : null
        if (branch && branch !== "all" && !picked) return res.status(404).json({ code: "NOT_FOUND" })
        const tz = picked?.timezone || branches.find((b) => b.status === "active")?.timezone || branches[0].timezone || "UTC"

        // Hasta hoy como mucho (en la hora del local)
        const today = todayIn(tz)
        const toYmd = to > today ? today : to
        const fromYmd = from > toYmd ? toYmd : from
        const days = daysBetween(fromYmd, toYmd) + 1
        const prevTo = addDays(fromYmd, -1)
        const prevFrom = addDays(fromYmd, -days)
        const utc = (ymd) => localToUtc(ymd, "00:00", tz)
        const range = { tenantId, branchId: picked?._id || null, from: utc(fromYmd), to: utc(addDays(toYmd, 1)) }
        const prevRange = { ...range, from: utc(prevFrom), to: utc(fromYmd) }
        if (!range.from || !range.to || !prevRange.from) return res.status(400).json({ code: "VALIDATION_ERROR" })

        const club = (req.restaurant.modules || []).includes("fidelizacion")
        const withOnline = !!OnlineOrder && (req.restaurant.modules || []).includes("pedidos_online")
        const [[facet], prev, reservations, newMembers, onlineRows] = await Promise.all([
            Sale.aggregate(salesPipeline(range, tz)).option({ maxTimeMS: 20_000 }),
            Sale.aggregate(kpiPipeline(prevRange)).option({ maxTimeMS: 20_000 }),
            Reservation.aggregate(reservationsPipeline(range)).option({ maxTimeMS: 10_000 }),
            club ? Customer.countDocuments({ "club.joined": true, "club.joinedAt": { $gte: range.from, $lt: range.to } }) : 0,
            withOnline ? OnlineOrder.aggregate(onlinePipeline(range)).option({ maxTimeMS: 10_000 }) : null,
        ])

        // Categoría de cada plato vendido (de la carta actual; un plato borrado queda "Sin categoría")
        const ids = (facet?.items || []).filter((i) => i._id.kind !== "set" && i._id.itemId && OBJECT_ID.test(String(i._id.itemId))).map((i) => i._id.itemId)
        const categories = new Map()
        if (ids.length) {
            const menu = await MenuItem.find({ tenantId, _id: { $in: ids } }).select("categoryId").lean()
            const cats = await MenuCategory.find({ tenantId, _id: { $in: [...new Set(menu.map((m) => String(m.categoryId)))] } }).select("names").lean()
            const catName = new Map(cats.map((c) => [String(c._id), Object.values(c.names || {}).find((v) => typeof v === "string" && v.trim()) || "Sin categoría"]))
            for (const m of menu) categories.set(String(m._id), catName.get(String(m.categoryId)) || "Sin categoría")
        }

        return res.status(200).json({
            ...shape({
                facet, prev, reservations, categories, newMembers, fromYmd, toYmd, prevFrom, prevTo, tz, club, online: onlineRows?.[0] || null,
                branch: picked?._id, branchNames: new Map(branches.map((b) => [String(b._id), b.name])),
            }),
            branchList: branches.map((b) => ({ id: String(b._id), name: b.name, active: b.status === "active" })),
        })
    } catch (error) {
        console.error("Admin metrics 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
})

module.exports = metricsRouter
module.exports.internals = { salesPipeline, kpiPipeline, reservationsPipeline, onlinePipeline, shape, fillDays, kpiOut }