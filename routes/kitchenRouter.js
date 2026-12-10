// ─────────────────────────────────────────────────────────────────────────────
// Pantalla de cocina / barra (KDS) desde los equipos del local (/local).
//
// Mismas guardas que el resto de /device: equipo vinculado + pedido firmado +
// empleado con sesión en el equipo, con rol de cocina, barra, encargado o
// dueño, y el módulo "cocina" contratado. Local y restaurante salen SIEMPRE del
// equipo. La estación sale del rol (cocina → cocina, barra → barra); encargado
// y dueño eligen cuál mirar.
//
//   - Comandas de cocina (tickets): se arman acá desde las comandas guardadas,
//     en orden de llegada (lo que salió al enviar o lo que se marchó después).
//     Lo que está "en espera" no aparece hasta que el camarero lo marcha.
//   - La cocina puede: cambiar el estado de cada plato (nuevo → preparando →
//     listo), reordenar tickets (arrastrar o flechas), unir dos tickets de la
//     misma mesa, despacharlos (listo) y recuperarlos, y marcar agotados.
//   - Nada de esto mueve plata: sin clave, pero todo validado y acotado.
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const mongoose = require("mongoose")
const { z } = require("zod")
const kitchenRouter = express.Router()

const TableSession = require("../models/TableSessionSchema")
const Order = require("../models/OrderSchema")
const KitchenTicket = require("../models/KitchenTicketSchema")
const { MenuCategory, MenuItem, LANGUAGES } = require("../models/MenuItemSchema")
const Branch = require("../models/BranchSchema")
const { deviceAuth, requireStaff, deviceLimiter } = require("./deviceRouter")

const KITCHEN_ROLES = ["cocina", "barra", "encargado", "admin"]
const STATIONS = KitchenTicket.STATIONS
const KITCHEN_STATUS = Order.KITCHEN_STATUS
const TICKET_KEY = KitchenTicket.KEY
const OBJECT_ID = /^[a-f0-9]{24}$/i
const KEEP_MS = 24 * 60 * 60 * 1000
const RECENT_MS = 2 * 60 * 60 * 1000

const needsCocina = (req, res, next) =>
    (req.restaurant.modules || []).includes("cocina") ? next() : res.status(403).json({ code: "MODULE_REQUIRED", module: "cocina" })
const { kitchenUpcoming } = require("./reservationRouter")
// Si la instalación tiene pedidos online, sus comandas aceptadas también salen en esta pantalla
const onlineSessions = (sc) => {
    try { return require("./onlineRouter").kitchenSessions(sc) } catch { return Promise.resolve([]) }
}
// Platos de una estación. Los cargados antes de que existiera "estación" no la tienen: son de cocina
const stationFilter = (station) => (station === "cocina"
    ? { $or: [{ station: "cocina" }, { station: { $exists: false } }, { station: null }] }
    : { station })
const guards = [deviceLimiter, deviceAuth, requireStaff(KITCHEN_ROLES), needsCocina]

const scope = (req) => ({ tenantId: req.device.tenantId, branchId: req.device.branchId })
const who = (req) => ({ id: req.staff.id, name: req.staff.name })
const bad = (res) => res.status(400).json({ code: "VALIDATION_ERROR" })
const fail = (res, label, error) => {
    console.error(`${label} 🔴`, error?.message)
    return res.status(500).json({ code: "INTERNAL_ERROR" })
}
const activeQty = (l) => (l.voided ? 0 : l.qty - (l.voidedQty || 0))
const firstName = (names, langs) => [...langs, ...LANGUAGES].map((l) => names?.[l]).find(Boolean) || "—"

// Estación: la del rol (cocina / barra); encargado y dueño la eligen (por defecto cocina)
function stationFor(req, asked) {
    if (req.staff.role === "cocina") return "cocina"
    if (req.staff.role === "barra") return "barra"
    return STATIONS.includes(asked) ? asked : "cocina"
}

// ─── Armado de tickets ────────────────────────────────────────────────────────
async function buildBoard(req, station) {
    const tables = await TableSession.find({ ...scope(req), status: "open" }).select("_id tableKey tableLabel guests").limit(300).lean()
    // Pedidos online aceptados: entran como una "mesa" más (Retiro #A3F7 / Envío #A3F7)
    const sessions = [...tables, ...(await onlineSessions(scope(req)))]
    if (!sessions.length) return { tickets: [], recent: [], byKey: new Map() }
    const bySession = new Map(sessions.map((s) => [String(s._id), s]))
    const orders = await Order.find({ ...scope(req), sessionId: { $in: sessions.map((s) => s._id) } }).sort({ createdAt: 1 }).limit(800).lean()

    const byKey = new Map()
    for (const o of orders) {
        const s = bySession.get(String(o.sessionId))
        const sentAt = new Date(o.createdAt ?? o._id.getTimestamp()).getTime()
        const held = []
        for (const l of o.lines) {
            if (l.kind === "set" || (l.station || "cocina") !== station) continue
            const qty = activeQty(l)
            if (qty <= 0) continue
            const line = {
                orderId: String(o._id), lineId: String(l._id), name: l.name, qty,
                options: (l.options || []).map((op) => op.name), note: l.note || "",
                step: l.setRef?.stepName || "", setName: l.setRef?.setName || "",
                status: l.kitchen?.status || "nuevo",
            }
            if (l.held) { held.push(line); continue }
            const batch = l.firedAt ? new Date(l.firedAt).getTime() : 0
            const key = `${o._id}:${batch}`
            if (!byKey.has(key)) {
                byKey.set(key, {
                    key, orderId: String(o._id), tableKey: o.tableKey, tableLabel: s?.tableLabel ?? o.tableKey, guests: s?.guests ?? 0,
                    at: batch || sentAt, fired: batch > 0, sentBy: o.sentBy?.name ?? "", lines: [], held: [], merged: [],
                })
            }
            byKey.get(key).lines.push(line)
        }
        // Lo que sigue en espera de esa comanda se muestra como aviso en su ticket (si existe)
        const base = byKey.get(`${o._id}:0`)
        if (base && held.length) base.held.push(...held)
    }

    const states = byKey.size
        ? await KitchenTicket.find({ ...scope(req), station, key: { $in: [...byKey.keys()] } }).lean()
        : []
    const stateOf = new Map(states.map((st) => [st.key, st]))
    for (const t of byKey.values()) {
        const st = stateOf.get(t.key)
        t.rank = st?.rank ?? t.at
        t.bumpedAt = st?.bumpedAt ?? null
        t.mergedInto = st?.mergedInto ?? null
    }
    // Unidos: el ticket se muestra dentro del otro (si el otro sigue en pantalla)
    for (const t of byKey.values()) {
        if (!t.mergedInto || t.bumpedAt) continue
        const into = byKey.get(t.mergedInto)
        if (!into || into.bumpedAt || into.mergedInto) { t.mergedInto = null; continue }
        into.merged.push({ key: t.key, at: t.at, lines: t.lines })
    }
    const now = Date.now()
    const tickets = [...byKey.values()]
        .filter((t) => !t.bumpedAt && !t.mergedInto && t.lines.length)
        .sort((a, b) => a.rank - b.rank || a.at - b.at)
    const recent = [...byKey.values()]
        .filter((t) => t.bumpedAt && !t.mergedInto && now - new Date(t.bumpedAt).getTime() < RECENT_MS)
        .sort((a, b) => new Date(b.bumpedAt) - new Date(a.bumpedAt)).slice(0, 10)
    return { tickets, recent, byKey }
}

const ticketOut = (t) => ({
    key: t.key, tableKey: t.tableKey, tableLabel: t.tableLabel, guests: t.guests, at: new Date(t.at), fired: t.fired,
    sentBy: t.sentBy, rank: t.rank, lines: t.lines, held: t.held,
    merged: t.merged.map((m) => ({ key: m.key, at: new Date(m.at), lines: m.lines })),
})

// Vista agregada: cuánto hay que hacer de cada plato (lo que no está listo ni falta)
function aggregate(tickets) {
    const m = new Map()
    for (const t of tickets) for (const l of [...t.lines, ...t.merged.flatMap((x) => x.lines)]) {
        if (l.status === "listo" || l.status === "sin_stock") continue
        const k = `${l.name}|${l.options.join(", ")}`
        const cur = m.get(k) ?? { name: l.name, options: l.options, qty: 0 }
        cur.qty += l.qty
        m.set(k, cur)
    }
    return [...m.values()].sort((a, b) => b.qty - a.qty || a.name.localeCompare(b.name, "es"))
}

const upsertState = (req, station, key, set) => KitchenTicket.updateOne(
    { ...scope(req), station, key },
    { $set: { ...set, expireAt: new Date(Date.now() + KEEP_MS) }, $setOnInsert: { ...scope(req), station, key } },
    { upsert: true, runValidators: true }
)

// ═════════════════════════════════════════════════════════════════════════════
//  Lectura: tablero de la estación
// ═════════════════════════════════════════════════════════════════════════════
kitchenRouter.get("/device/kitchen", ...guards, async (req, res) => {
    try {
        const station = stationFor(req, req.query.station)
        const [{ tickets, recent }, upcoming] = await Promise.all([buildBoard(req, station), kitchenUpcoming(scope(req), station)])
        return res.status(200).json({
            station, canChooseStation: !["cocina", "barra"].includes(req.staff.role),
            tickets: tickets.map(ticketOut), recent: recent.map(ticketOut), aggregate: aggregate(tickets), now: new Date(),
            // Reservas con menú especial desde 3 h antes (todavía no son comanda: se ven para preparar)
            upcoming,
        })
    } catch (error) {
        return fail(res, "Kitchen board", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Estado de los platos (nuevo → preparando → listo)
// ═════════════════════════════════════════════════════════════════════════════
const statusSchema = z.strictObject({
    station: z.enum(STATIONS).optional(),
    items: z.array(z.strictObject({ orderId: z.string().regex(OBJECT_ID), lineId: z.string().regex(OBJECT_ID) })).min(1).max(100),
    status: z.enum(KITCHEN_STATUS),
})

// Aplica un estado a líneas que existen en el tablero de ESTA estación
async function setLineStatus(req, station, items, status) {
    const { byKey } = await buildBoard(req, station)
    const valid = new Set()
    for (const t of byKey.values()) for (const l of t.lines) valid.add(`${l.orderId}:${l.lineId}`)
    if (items.some((i) => !valid.has(`${i.orderId}:${i.lineId}`))) return { error: "NOT_FOUND" }
    const byOrder = new Map()
    for (const i of items) byOrder.set(i.orderId, [...(byOrder.get(i.orderId) || []), new mongoose.Types.ObjectId(i.lineId)])
    const value = { status, at: new Date(), by: who(req) }
    for (const [orderId, ids] of byOrder) {
        await Order.updateOne({ _id: orderId, ...scope(req) }, { $set: { "lines.$[l].kitchen": value } }, { arrayFilters: [{ "l._id": { $in: ids } }] })
    }
    return { ok: true }
}

kitchenRouter.post("/device/kitchen/lines/status", ...guards, async (req, res) => {
    const parsed = statusSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const station = stationFor(req, parsed.data.station)
        const r = await setLineStatus(req, station, parsed.data.items, parsed.data.status)
        if (r.error) return res.status(404).json({ code: r.error })
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Kitchen line status", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  "No hay": un plato ya pedido que no se puede hacer
// ═════════════════════════════════════════════════════════════════════════════
// La línea queda "sin_stock" (al camarero le llega el aviso para anularla o
// cambiarla; la cuenta no se toca: anular es del camarero con su clave y motivo).
// Con soldOut, el plato además queda agotado en la carta de este local, así no
// se vuelve a pedir. Se deshace marcando la línea otra vez como "nuevo".
const outSchema = z.strictObject({
    station: z.enum(STATIONS).optional(),
    orderId: z.string().regex(OBJECT_ID),
    lineId: z.string().regex(OBJECT_ID),
    soldOut: z.boolean().default(true),
})
kitchenRouter.post("/device/kitchen/lines/out", ...guards, async (req, res) => {
    const parsed = outSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    const { orderId, lineId, soldOut } = parsed.data
    try {
        const station = stationFor(req, parsed.data.station)
        // Solo una línea que está en el tablero de ESTA estación (ni ajena ni de otro local)
        const r = await setLineStatus(req, station, [{ orderId, lineId }], "sin_stock")
        if (r.error) return res.status(404).json({ code: r.error })
        let soldOutDone = false
        if (soldOut) {
            const order = await Order.findOne({ _id: orderId, ...scope(req) }).select("lines._id lines.itemId lines.resRef").lean()
            const line = order?.lines.find((l) => String(l._id) === lineId)
            // Un plato creado para una reserva no está en la carta: no hay nada que agotar
            // (la línea ya se comprobó en el tablero de ESTA estación: el plato es de acá)
            if (line && !line.resRef?.itemKey) {
                const { tenantId, branchId } = scope(req)
                const u = await MenuItem.updateOne(
                    { _id: line.itemId, tenantId, $or: [{ branchIds: { $size: 0 } }, { branchIds: branchId }] },
                    { $addToSet: { soldOutIn: branchId } }
                )
                soldOutDone = u.matchedCount > 0
            }
        }
        console.info(`No hay · comanda ${orderId} · línea ${lineId}${soldOutDone ? " · agotado en carta" : ""} · por ${req.staff.name}`)
        return res.status(200).json({ ok: true, soldOut: soldOutDone })
    } catch (error) {
        return fail(res, "Kitchen line out", error)
    }
})

// Deshacer un "No hay": la línea vuelve a "nuevo" y, con restock, el plato sale de agotados
const backSchema = z.strictObject({
    station: z.enum(STATIONS).optional(),
    orderId: z.string().regex(OBJECT_ID),
    lineId: z.string().regex(OBJECT_ID),
    restock: z.boolean().default(true),
})
kitchenRouter.post("/device/kitchen/lines/back", ...guards, async (req, res) => {
    const parsed = backSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    const { orderId, lineId, restock } = parsed.data
    try {
        const station = stationFor(req, parsed.data.station)
        const r = await setLineStatus(req, station, [{ orderId, lineId }], "nuevo")
        if (r.error) return res.status(404).json({ code: r.error })
        let restocked = false
        if (restock) {
            const order = await Order.findOne({ _id: orderId, ...scope(req) }).select("lines._id lines.itemId lines.resRef").lean()
            const line = order?.lines.find((l) => String(l._id) === lineId)
            if (line && !line.resRef?.itemKey) {
                const { tenantId, branchId } = scope(req)
                const u = await MenuItem.updateOne({ _id: line.itemId, tenantId }, { $pull: { soldOutIn: branchId } })
                restocked = u.matchedCount > 0
            }
        }
        console.info(`Vuelve a haber · comanda ${orderId} · línea ${lineId}${restocked ? " · fuera de agotados" : ""} · por ${req.staff.name}`)
        return res.status(200).json({ ok: true, restocked })
    } catch (error) {
        return fail(res, "Kitchen line back", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Ordenar, unir, despachar y recuperar tickets
// ═════════════════════════════════════════════════════════════════════════════
const keySchema = z.string().regex(TICKET_KEY)
const moveSchema = z.strictObject({ station: z.enum(STATIONS).optional(), key: keySchema, rank: z.number().finite().min(0).max(1e15) })
const mergeSchema = z.strictObject({ station: z.enum(STATIONS).optional(), from: keySchema, into: keySchema.nullable() })
const bumpSchema = z.strictObject({ station: z.enum(STATIONS).optional(), key: keySchema })

// Mover un ticket: el equipo manda la posición nueva (entre sus vecinos)
kitchenRouter.post("/device/kitchen/tickets/move", ...guards, async (req, res) => {
    const parsed = moveSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const station = stationFor(req, parsed.data.station)
        const { byKey } = await buildBoard(req, station)
        const t = byKey.get(parsed.data.key)
        if (!t || t.bumpedAt || t.mergedInto) return res.status(404).json({ code: "NOT_FOUND" })
        await upsertState(req, station, t.key, { rank: parsed.data.rank })
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Kitchen move ticket", error)
    }
})

// Unir dos tickets de la MISMA mesa (into null = separar)
kitchenRouter.post("/device/kitchen/tickets/merge", ...guards, async (req, res) => {
    const parsed = mergeSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    const { from, into } = parsed.data
    if (from === into) return res.status(400).json({ code: "SAME_TICKET" })
    try {
        const station = stationFor(req, parsed.data.station)
        const { byKey } = await buildBoard(req, station)
        const a = byKey.get(from)
        if (!a || a.bumpedAt) return res.status(404).json({ code: "NOT_FOUND" })
        if (into === null) {
            await upsertState(req, station, from, { mergedInto: null })
            return res.status(200).json({ ok: true })
        }
        const other = byKey.get(into)
        if (!other || other.bumpedAt || other.mergedInto) return res.status(404).json({ code: "NOT_FOUND" })
        if (a.tableKey !== other.tableKey) return res.status(409).json({ code: "DIFFERENT_TABLE" })
        // La base es siempre la que llegó primero; la otra se muestra como "sumado a las…"
        const [base, added] = a.at <= other.at ? [a, other] : [other, a]
        // Lo que estaba unido a la que se suma pasa a la base (sin cadenas de uniones)
        const children = [...byKey.values()].filter((t) => t.mergedInto === added.key).map((t) => t.key)
        for (const k of children) await upsertState(req, station, k, { mergedInto: base.key })
        await upsertState(req, station, added.key, { mergedInto: base.key })
        await upsertState(req, station, base.key, { mergedInto: null, rank: Math.min(a.rank, other.rank) })
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Kitchen merge tickets", error)
    }
})

// Despachar (listo): todos sus platos pasan a "listo" y sale de la pantalla
kitchenRouter.post("/device/kitchen/tickets/bump", ...guards, async (req, res) => {
    const parsed = bumpSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const station = stationFor(req, parsed.data.station)
        const { byKey } = await buildBoard(req, station)
        const t = byKey.get(parsed.data.key)
        if (!t || t.bumpedAt || t.mergedInto) return res.status(404).json({ code: "NOT_FOUND" })
        const kids = t.merged.map((m) => m.key)
        const items = [...t.lines, ...t.merged.flatMap((m) => m.lines)].map((l) => ({ orderId: l.orderId, lineId: l.lineId }))
        await setLineStatus(req, station, items, "listo")
        const at = new Date()
        for (const k of [t.key, ...kids]) await upsertState(req, station, k, { bumpedAt: at, bumpedBy: who(req) })
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Kitchen bump ticket", error)
    }
})

// Recuperar uno despachado (se despachó por error): vuelve a la pantalla
kitchenRouter.post("/device/kitchen/tickets/recall", ...guards, async (req, res) => {
    const parsed = bumpSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const station = stationFor(req, parsed.data.station)
        const { byKey } = await buildBoard(req, station)
        const t = byKey.get(parsed.data.key)
        if (!t || !t.bumpedAt) return res.status(404).json({ code: "NOT_FOUND" })
        const kids = [...byKey.values()].filter((x) => x.mergedInto === t.key).map((x) => x.key)
        for (const k of [t.key, ...kids]) await upsertState(req, station, k, { bumpedAt: null })
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Kitchen recall ticket", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Agotados
// ═════════════════════════════════════════════════════════════════════════════
kitchenRouter.get("/device/kitchen/items", ...guards, async (req, res) => {
    try {
        const station = stationFor(req, req.query.station)
        const { tenantId, branchId } = scope(req)
        const [branch, cats, items] = await Promise.all([
            Branch.findOne({ _id: branchId, tenantId }).select("languages").lean(),
            MenuCategory.find({ tenantId, active: true }).select("_id names position").sort({ position: 1 }).lean(),
            MenuItem.find({ tenantId, active: true, $and: [stationFilter(station), { $or: [{ branchIds: { $size: 0 } }, { branchIds: branchId }] }] })
                .select("names categoryId soldOutIn position").sort({ position: 1 }).limit(500).lean(),
        ])
        const langs = branch?.languages || []
        const catName = new Map(cats.map((c) => [String(c._id), firstName(c.names, langs)]))
        return res.status(200).json({
            station,
            items: items.filter((i) => catName.has(String(i.categoryId))).map((i) => ({
                id: String(i._id), name: firstName(i.names, langs), category: catName.get(String(i.categoryId)),
                soldOut: (i.soldOutIn || []).some((b) => String(b) === String(branchId)),
            })),
        })
    } catch (error) {
        return fail(res, "Kitchen items", error)
    }
})

const soldOutSchema = z.strictObject({ soldOut: z.boolean() })

kitchenRouter.post("/device/kitchen/items/:itemId/sold-out", ...guards, async (req, res) => {
    if (!OBJECT_ID.test(req.params.itemId)) return res.status(404).json({ code: "NOT_FOUND" })
    const parsed = soldOutSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const { tenantId, branchId } = scope(req)
        const r = await MenuItem.updateOne(
            { _id: req.params.itemId, tenantId, active: true, $or: [{ branchIds: { $size: 0 } }, { branchIds: branchId }] },
            parsed.data.soldOut ? { $addToSet: { soldOutIn: branchId } } : { $pull: { soldOutIn: branchId } }
        )
        if (!r.matchedCount) return res.status(404).json({ code: "NOT_FOUND" })
        console.info(`Agotado · ${req.params.itemId} · ${parsed.data.soldOut ? "sí" : "no"} · por ${req.staff.name}`)
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Kitchen sold out", error)
    }
})

module.exports = kitchenRouter