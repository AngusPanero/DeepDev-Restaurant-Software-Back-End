// ─────────────────────────────────────────────────────────────────────────────
// Reservas de mesa: equipos del local (/local) y panel del dueño (/admin).
//
//   Alta, edición, cancelar y "no vino":
//     - desde la pantalla de caja (equipo tipo caja), con Caja o el dueño
//       adentro y SU clave (checkEmployeePin: 5 fallos → 423);
//     - desde /admin, con la clave de firma del dueño (ownerSign).
//   Sentar la reserva (abre la mesa y carga el menú especial): cualquier
//   empleado de sala, sin clave, igual que abrir una mesa.
//
//   Una reserva no bloquea la mesa. La única regla dura: la misma mesa no puede
//   tener dos reservas activas con menos de 30 min entre el fin de una y el
//   inicio de la otra. Se chequea con el candado de reservas del plano tomado
//   (findOneAndUpdate atómico): dos altas a la vez → una 201 y la otra 409.
//
//   Precios del menú especial: los pone quien reserva y los guarda el servidor;
//   al sentar y al pedir extras el precio sale de la reserva, nunca del equipo.
//   Local y restaurante salen SIEMPRE del equipo o del token, nunca del body.
//   Fechas: el equipo manda día y hora del LOCAL; se pasan a UTC con su zona.
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const crypto = require("crypto")
const mongoose = require("mongoose")
const { z } = require("zod")
const reservationRouter = express.Router()

const Reservation = require("../models/ReservationSchema")
const Branch = require("../models/BranchSchema")
const FloorPlan = require("../models/FloorPlanSchema")
const TableSession = require("../models/TableSessionSchema")
const Order = require("../models/OrderSchema")
const { MenuCategory, MenuItem, ALLERGENS, STATIONS, LANGUAGES } = require("../models/MenuItemSchema")
const { serverCurrency } = require("../models/TenantSchema")
const { deviceAuth, requireStaff, deviceLimiter, checkEmployeePin } = require("./deviceRouter")
const { ownerGuards, ownerSign, validId } = require("../middleware/ownerGuard")
const { audit } = require("../middleware/requireSignature")
const { line } = require("../utils/validators")

const { ACTIVE, GAP_MIN, LIMITS } = Reservation
const SALA_ROLES = ["camarero", "encargado", "caja", "admin"]
const DESK_ROLES = ["caja", "admin"] // reservan Caja (el encargado) y el dueño
const OBJECT_ID = /^[a-f0-9]{24}$/i
const KEY = /^[a-z0-9-]{1,24}$/
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/
const YMD = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/
const MIN = 60 * 1000
const SHOW_BEFORE_MS = 3 * 60 * MIN // plano y cocina muestran la reserva desde 3 h antes
const LOCK_MS = 10 * 1000

// ─── Ayudas ───────────────────────────────────────────────────────────────────
const bad = (res) => res.status(400).json({ code: "VALIDATION_ERROR" })
const fail = (res, label, error) => {
    console.error(`${label} 🔴`, error?.message)
    return res.status(500).json({ code: "INTERNAL_ERROR" })
}
const firstName = (names, langs) => [...(langs || []), ...LANGUAGES].map((l) => names?.[l]).find(Boolean) || "—"
const deviceScope = (req) => ({ tenantId: req.device.tenantId, branchId: req.device.branchId })

// Minutos de diferencia entre la zona y UTC en ese instante (respeta el horario de verano)
function tzOffsetMin(tz, date) {
    const p = new Intl.DateTimeFormat("en-US", {
        timeZone: tz, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
    }).formatToParts(date)
    const g = (t) => Number(p.find((x) => x.type === t)?.value)
    return Math.round((Date.UTC(g("year"), g("month") - 1, g("day"), g("hour") % 24, g("minute"), g("second")) - date.getTime()) / MIN)
}
// Día y hora del local → instante UTC. null si la fecha no existe (31 de febrero)
function localToUtc(ymd, hm, tz) {
    const [y, m, d] = ymd.split("-").map(Number)
    const [h, mi] = hm.split(":").map(Number)
    const guess = Date.UTC(y, m - 1, d, h, mi)
    const check = new Date(Date.UTC(y, m - 1, d))
    if (check.getUTCMonth() !== m - 1 || check.getUTCDate() !== d) return null
    let t = guess - tzOffsetMin(tz, new Date(guess)) * MIN
    t = guess - tzOffsetMin(tz, new Date(t)) * MIN
    return new Date(t)
}
const nextDay = (ymd) => {
    const [y, m, d] = ymd.split("-").map(Number)
    return new Date(Date.UTC(y, m - 1, d + 1)).toISOString().slice(0, 10)
}
// Instante UTC → día y hora del local (para devolver al equipo lo que cargó)
function utcToLocal(date, tz) {
    const p = new Intl.DateTimeFormat("en-CA", { timeZone: tz, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }).formatToParts(date)
    const g = (t) => p.find((x) => x.type === t)?.value
    return { date: `${g("year")}-${g("month")}-${g("day")}`, time: `${g("hour")}:${g("minute")}` }
}

// Mesas del plano de este local
async function planTables(ctx) {
    const plan = await FloorPlan.findOne(ctx).select("floors").lean()
    const map = new Map()
    for (const f of plan?.floors || []) for (const t of f.tables || []) map.set(t.key, { label: t.label, floorKey: f.key, seats: t.seats })
    return map
}

// Candado de reservas del local (atómico, vence solo a los 10 s)
async function withLock(ctx, fn) {
    const id = crypto.randomUUID()
    for (let i = 0; i < 8; i++) {
        const now = new Date()
        const got = await FloorPlan.findOneAndUpdate(
            { ...ctx, $or: [{ resLockUntil: null }, { resLockUntil: { $lt: now } }] },
            { $set: { resLockUntil: new Date(now.getTime() + LOCK_MS), resLockId: id } },
            { returnDocument: "after" }
        ).select("_id").lean()
        if (got) {
            try {
                return await fn()
            } finally {
                await FloorPlan.updateOne({ ...ctx, resLockId: id }, { $set: { resLockUntil: null, resLockId: null } })
            }
        }
        // Sin plano no hay mesas que reservar
        if (i === 0 && !(await FloorPlan.exists(ctx))) return { status: 404, body: { code: "NOT_FOUND" } }
        await new Promise((r) => setTimeout(r, 150 + Math.floor(Math.random() * 150)))
    }
    return { status: 409, body: { code: "RESERVATIONS_BUSY" } }
}

// Reservas activas de esas mesas que quedan a menos de 30 min (antes o después)
function conflictsFor(ctx, tableKeys, startAt, endAt, exceptId) {
    const gap = GAP_MIN * MIN
    return Reservation.find({
        ...ctx, status: { $in: ACTIVE }, tableKeys: { $in: tableKeys },
        startAt: { $lt: new Date(endAt.getTime() + gap) }, endAt: { $gt: new Date(startAt.getTime() - gap) },
        ...(exceptId ? { _id: { $ne: exceptId } } : {}),
    }).select("tableKeys tableLabels startAt endAt").limit(10).lean()
}

// ─── Validación ───────────────────────────────────────────────────────────────
// Texto que puede ir a un ticket: sin caracteres de control (abren el cajón, cortan el papel)
const text = (max) => line(0, max).optional().default("")
const itemIn = z.strictObject({
    key: z.string().regex(KEY),
    menuItemId: z.string().regex(OBJECT_ID).nullable(),
    name: line(1, LIMITS.itemName).optional(),
    station: z.enum(STATIONS).optional(),
    drink: z.boolean().optional(),
    allergens: z.array(z.enum(ALLERGENS)).max(ALLERGENS.length).optional(),
    noAllergens: z.boolean().optional(), // plato creado: "sin alérgenos" tiene que ser una elección explícita
    perPerson: z.boolean(),
    qty: z.number().int().min(1).max(LIMITS.qty).default(1),
    extraCents: z.number().int().min(0).max(LIMITS.maxCents).optional(),
    note: text(LIMITS.itemNote),
})
const specialIn = z.strictObject({
    title: line(1, LIMITS.title),
    pricePerPersonCents: z.number().int().min(0).max(LIMITS.maxCents),
    steps: z.array(z.strictObject({
        key: z.string().regex(KEY),
        name: line(1, 40),
        items: z.array(itemIn).min(1).max(LIMITS.itemsPerStep),
    })).min(1).max(LIMITS.steps),
})
const reservationIn = z.strictObject({
    date: z.string().regex(YMD),
    time: z.string().regex(HHMM),
    durationMin: z.number().int().min(LIMITS.minDuration).max(LIMITS.maxDuration).optional(),
    tableKeys: z.array(z.string().regex(KEY)).min(1).max(LIMITS.tables),
    guests: z.number().int().min(1).max(LIMITS.guests),
    name: line(1, LIMITS.name),
    phone: z.string().trim().max(LIMITS.phone).regex(/^[+0-9 ()-]*$/).optional().default(""),
    note: text(LIMITS.note),
    special: specialIn.nullable().optional().default(null),
})
const pinSchema = z.string().regex(/^\d{4,6}$/)

// Arma el menú especial: los platos de carta se copian desde la carta (nombre,
// estación, alérgenos, precio de un extra); los creados necesitan todo eso.
async function buildSpecial(ctx, special, langs) {
    if (!special) return { special: null }
    const items = special.steps.flatMap((s) => s.items)
    if (items.length > LIMITS.items) return { error: "VALIDATION_ERROR" }
    const keys = [...special.steps.map((s) => `s:${s.key}`), ...items.map((i) => `i:${i.key}`)]
    if (new Set(keys).size !== keys.length) return { error: "VALIDATION_ERROR" }
    const ids = [...new Set(items.filter((i) => i.menuItemId).map((i) => i.menuItemId))]
    const [found, cats] = ids.length
        ? await Promise.all([
            MenuItem.find({ _id: { $in: ids }, tenantId: ctx.tenantId, active: true, $or: [{ branchIds: { $size: 0 } }, { branchIds: ctx.branchId }] })
                .select("names course station allergens priceCents categoryId").lean(),
            MenuCategory.find({ tenantId: ctx.tenantId, active: true }).select("_id").lean(),
        ])
        : [[], []]
    const activeCats = new Set(cats.map((c) => String(c._id)))
    const byId = new Map(found.filter((i) => activeCats.has(String(i.categoryId))).map((i) => [String(i._id), i]))
    const steps = []
    for (const s of special.steps) {
        const out = []
        for (const it of s.items) {
            if (it.menuItemId) {
                const m = byId.get(it.menuItemId)
                if (!m) return { error: "ITEM_UNAVAILABLE" }
                out.push({
                    key: it.key, menuItemId: m._id, name: firstName(m.names, langs), station: m.station || "cocina",
                    drink: m.course === "bebida", allergens: m.allergens || [], perPerson: it.perPerson, qty: it.qty,
                    extraCents: it.extraCents ?? m.priceCents, note: it.note,
                })
            } else {
                if (!it.name || !it.station || it.extraCents === undefined) return { error: "VALIDATION_ERROR" }
                const allergens = [...new Set(it.allergens || [])]
                if (!allergens.length && it.noAllergens !== true) return { error: "ALLERGENS_REQUIRED", itemName: it.name }
                out.push({
                    key: it.key, menuItemId: null, name: it.name, station: it.station, drink: !!it.drink, allergens,
                    perPerson: it.perPerson, qty: it.qty, extraCents: it.extraCents, note: it.note,
                })
            }
        }
        steps.push({ key: s.key, name: s.name, items: out })
    }
    return { special: { title: special.title, pricePerPersonCents: special.pricePerPersonCents, steps } }
}

// Valida y arma los campos de la reserva. Devuelve { fields, branch } o { status, body }
async function buildFields(ctx, data, { allowPast = false } = {}) {
    const branch = await Branch.findOne({ _id: ctx.branchId, tenantId: ctx.tenantId, status: "active" }).select("timezone languages reservations").lean()
    if (!branch) return { status: 404, body: { code: "NOT_FOUND" } }
    const startAt = localToUtc(data.date, data.time, branch.timezone)
    if (!startAt) return { status: 400, body: { code: "VALIDATION_ERROR" } }
    const now = Date.now()
    if (!allowPast && startAt.getTime() < now - 15 * MIN) return { status: 409, body: { code: "RESERVATION_IN_PAST" } }
    if (startAt.getTime() > now + LIMITS.maxDaysAhead * 24 * 60 * MIN) return { status: 409, body: { code: "RESERVATION_TOO_FAR" } }
    const keys = [...new Set(data.tableKeys)]
    if (keys.length !== data.tableKeys.length) return { status: 400, body: { code: "VALIDATION_ERROR" } }
    const tables = await planTables(ctx)
    if (keys.some((k) => !tables.has(k))) return { status: 404, body: { code: "TABLE_NOT_FOUND" } }
    const built = await buildSpecial(ctx, data.special, branch.languages)
    if (built.error) return { status: built.error === "VALIDATION_ERROR" ? 400 : 409, body: { code: built.error, ...(built.itemName ? { itemName: built.itemName } : {}) } }
    const cfg = branch.reservations || {}
    const durationMin = data.durationMin ?? (built.special ? cfg.specialDurationMin || 180 : cfg.durationMin || 90)
    const endAt = new Date(startAt.getTime() + durationMin * MIN)
    const keepDays = cfg.keepDays || 30
    return {
        branch,
        fields: {
            tableKeys: keys, tableLabels: keys.map((k) => tables.get(k).label), startAt, endAt, durationMin,
            guests: data.guests, name: data.name, phone: data.phone, note: data.note, special: built.special,
            expireAt: new Date(endAt.getTime() + keepDays * 24 * 60 * MIN),
        },
        // Aviso (no impide): más comensales que lugares en las mesas
        seats: keys.reduce((n, k) => n + (tables.get(k).seats || 0), 0),
    }
}

const conflictBody = (list, tz) => ({
    code: "RESERVATION_CONFLICT", gapMin: GAP_MIN,
    conflicts: list.map((c) => ({ tables: c.tableLabels, from: utcToLocal(c.startAt, tz).time, to: utcToLocal(c.endAt, tz).time, date: utcToLocal(c.startAt, tz).date })),
})

// Alta y edición (compartidas por caja y /admin)
async function createReservation(ctx, data, actor) {
    const built = await buildFields(ctx, data)
    if (!built.fields) return built
    return withLock(ctx, async () => {
        const clash = await conflictsFor(ctx, built.fields.tableKeys, built.fields.startAt, built.fields.endAt)
        if (clash.length) return { status: 409, body: conflictBody(clash, built.branch.timezone) }
        const r = await Reservation.create({ ...ctx, ...built.fields, createdBy: { ...actor, at: new Date() } })
        return { status: 201, body: { reservation: reservationOut(typeof r.toObject === "function" ? r.toObject() : r, built.branch, { full: true }), overSeats: built.fields.guests > built.seats } }
    })
}
async function updateReservation(ctx, id, data, actor) {
    const current = await Reservation.findOne({ _id: id, ...ctx }).select("status startAt").lean()
    if (!current) return { status: 404, body: { code: "NOT_FOUND" } }
    if (current.status !== "confirmada") return { status: 409, body: { code: "RESERVATION_NOT_EDITABLE" } }
    const built = await buildFields(ctx, data, { allowPast: current.startAt.getTime() < Date.now() })
    if (!built.fields) return built
    return withLock(ctx, async () => {
        const clash = await conflictsFor(ctx, built.fields.tableKeys, built.fields.startAt, built.fields.endAt, current._id)
        if (clash.length) return { status: 409, body: conflictBody(clash, built.branch.timezone) }
        // Solo si sigue confirmada (si la sentaron o cancelaron en el medio, no se pisa)
        const r = await Reservation.findOneAndUpdate(
            { _id: current._id, ...ctx, status: "confirmada" },
            { $set: { ...built.fields, updatedBy: { ...actor, at: new Date() } } },
            { returnDocument: "after", runValidators: true }
        ).lean()
        if (!r) return { status: 409, body: { code: "RESERVATION_NOT_EDITABLE" } }
        return { status: 200, body: { reservation: reservationOut(r, built.branch, { full: true }), overSeats: built.fields.guests > built.seats } }
    })
}
// Cancelar o "no vino": cambia el estado (no se borra; queda quién lo hizo)
async function closeReservation(ctx, id, status, actor) {
    const filter = { _id: id, ...ctx, status: "confirmada" }
    if (status === "no_vino") filter.startAt = { $lte: new Date() } // antes de la hora es cancelar
    const r = await Reservation.findOneAndUpdate(filter, { $set: { status, closedBy: { ...actor, at: new Date() } } }, { returnDocument: "after" }).lean()
    if (!r) {
        const exists = await Reservation.findOne({ _id: id, ...ctx }).select("status startAt").lean()
        if (!exists) return { status: 404, body: { code: "NOT_FOUND" } }
        if (exists.status === "confirmada" && status === "no_vino") return { status: 409, body: { code: "NO_SHOW_TOO_EARLY" } }
        return { status: 409, body: { code: "RESERVATION_NOT_EDITABLE" } }
    }
    return { status: 200, body: { ok: true } }
}

// ─── Salida ───────────────────────────────────────────────────────────────────
// full = con teléfono y menú completo (solo Caja y el dueño)
function reservationOut(r, branch, { full = false } = {}) {
    const tz = branch?.timezone || "UTC"
    const local = utcToLocal(new Date(r.startAt), tz)
    return {
        id: String(r._id), tableKeys: r.tableKeys, tableLabels: r.tableLabels,
        startAt: r.startAt, endAt: r.endAt, durationMin: r.durationMin, date: local.date, time: local.time,
        guests: r.guests, name: r.name, status: r.status, seatedAt: r.seatedAt ?? null,
        noShowAlertAt: new Date(new Date(r.startAt).getTime() + (branch?.reservations?.noShowAlertMin || 20) * MIN),
        special: r.special
            ? full
                ? {
                    title: r.special.title, pricePerPersonCents: r.special.pricePerPersonCents,
                    steps: r.special.steps.map((s) => ({
                        key: s.key, name: s.name,
                        items: s.items.map((i) => ({
                            key: i.key, menuItemId: i.menuItemId ? String(i.menuItemId) : null, name: i.name, station: i.station, drink: !!i.drink,
                            allergens: i.allergens || [], perPerson: i.perPerson, qty: i.qty, extraCents: i.extraCents, note: i.note || "",
                        })),
                    })),
                }
                : { title: r.special.title }
            : null,
        ...(full ? {
            phone: r.phone || "", note: r.note || "",
            createdBy: r.createdBy?.name ?? "", updatedBy: r.updatedBy?.name ?? null,
            closedBy: r.closedBy ? { name: r.closedBy.name, at: r.closedBy.at } : null,
        } : {}),
    }
}

// Agenda de un día del local
async function dayList(ctx, ymd) {
    const branch = await Branch.findOne({ _id: ctx.branchId, tenantId: ctx.tenantId }).select("timezone reservations").lean()
    if (!branch) return { status: 404, body: { code: "NOT_FOUND" } }
    const from = localToUtc(ymd, "00:00", branch.timezone)
    const to = localToUtc(nextDay(ymd), "00:00", branch.timezone)
    if (!from || !to) return { status: 400, body: { code: "VALIDATION_ERROR" } }
    const list = await Reservation.find({ ...ctx, startAt: { $gte: from, $lt: to } }).sort({ startAt: 1 }).limit(300).lean()
    return {
        status: 200,
        body: {
            date: ymd, timezone: branch.timezone, gapMin: GAP_MIN, settings: settingsOut(branch), now: new Date(), currency: serverCurrency(),
            reservations: list.map((r) => reservationOut(r, branch, { full: true })),
        },
    }
}
const settingsOut = (b) => ({
    durationMin: b.reservations?.durationMin ?? 90, specialDurationMin: b.reservations?.specialDurationMin ?? 180,
    noShowAlertMin: b.reservations?.noShowAlertMin ?? 20, keepDays: b.reservations?.keepDays ?? 30,
})

// ─── Para otros routers ───────────────────────────────────────────────────────
// Plano: reservas que vienen (desde 3 h antes) y las sentadas en mesas abiertas.
// Sin teléfono ni nota: lo ve todo el personal.
async function planReservations(ctx, openSessionIds = []) {
    const now = Date.now()
    const [branch, list] = await Promise.all([
        Branch.findOne({ _id: ctx.branchId, tenantId: ctx.tenantId }).select("timezone reservations").lean(),
        Reservation.find({
            ...ctx,
            $or: [
                { status: "confirmada", startAt: { $lte: new Date(now + SHOW_BEFORE_MS) }, endAt: { $gt: new Date(now) } },
                ...(openSessionIds.length ? [{ status: "sentada", sessionId: { $in: openSessionIds } }] : []),
            ],
        }).sort({ startAt: 1 }).limit(200).lean(),
    ])
    return list.map((r) => ({ ...reservationOut(r, branch), sessionId: r.sessionId ? String(r.sessionId) : null }))
}

// Cocina: reservas con menú especial desde 3 h antes, solo los platos de esta estación.
// Ya sentadas: lo que sigue en espera de "marchar" (sale de la comanda real).
async function kitchenUpcoming(ctx, station) {
    const now = Date.now()
    const list = await Reservation.find({
        ...ctx, special: { $ne: null },
        $or: [
            { status: "confirmada", startAt: { $lte: new Date(now + SHOW_BEFORE_MS) }, endAt: { $gt: new Date(now) } },
            { status: "sentada", sessionId: { $ne: null }, endAt: { $gt: new Date(now - 3 * 60 * MIN) } },
        ],
    }).sort({ startAt: 1 }).limit(30).lean()
    const seated = list.filter((r) => r.status === "sentada")
    const orders = seated.length
        ? await Order.find({ ...ctx, sessionId: { $in: seated.map((r) => r.sessionId) }, "lines.resRef.reservationId": { $in: seated.map((r) => r._id) } })
            .select("sessionId lines").limit(200).lean()
        : []
    const open = seated.length
        ? new Set((await TableSession.find({ ...ctx, _id: { $in: seated.map((r) => r.sessionId) }, status: "open" }).select("_id").lean()).map((x) => String(x._id)))
        : new Set()
    const out = []
    for (const r of list) {
        let steps
        if (r.status === "sentada") {
            if (!open.has(String(r.sessionId))) continue
            const held = orders.filter((o) => String(o.sessionId) === String(r.sessionId)).flatMap((o) => o.lines)
                .filter((l) => l.held && !l.voided && l.qty - (l.voidedQty || 0) > 0 && l.station === station && l.resRef)
            steps = r.special.steps.map((s) => ({
                name: s.name,
                items: held.filter((l) => l.setRef?.stepKey === s.key).map((l) => ({
                    name: l.name, qty: l.qty - (l.voidedQty || 0), note: l.note || "",
                    allergens: s.items.find((i) => i.key === l.resRef.itemKey)?.allergens || [],
                })),
            }))
        } else {
            steps = r.special.steps.map((s) => ({
                name: s.name,
                items: s.items.filter((i) => i.station === station).map((i) => ({
                    name: i.name, qty: i.perPerson ? r.guests : i.qty, note: i.note || "", allergens: i.allergens || [],
                })),
            }))
        }
        steps = steps.filter((s) => s.items.length)
        if (!steps.length) continue
        out.push({ id: String(r._id), startAt: r.startAt, tableLabels: r.tableLabels, guests: r.guests, title: r.special.title, seated: r.status === "sentada", steps })
    }
    return out
}

// Menú especial de la mesa (para que el camarero sume extras)
async function sessionSpecial(ctx, reservationId) {
    if (!reservationId) return null
    const r = await Reservation.findOne({ _id: reservationId, ...ctx }).select("special guests name startAt").lean()
    if (!r) return null
    return {
        id: String(r._id), name: r.name, guests: r.guests,
        special: r.special ? {
            title: r.special.title, pricePerPersonCents: r.special.pricePerPersonCents,
            items: r.special.steps.flatMap((s) => s.items.map((i) => ({
                key: i.key, name: i.name, stepName: s.name, extraCents: i.extraCents, drink: !!i.drink, perPerson: i.perPerson, allergens: i.allergens || [],
            }))),
        } : null,
    }
}

// Extras pedidos por el camarero desde la pestaña "Menú especial": precio de la reserva
// (cubierto extra = precio por persona + una porción de cada plato por persona).
function priceSpecialLines(input, reservation) {
    const sp = reservation?.special
    if (!sp) return { error: "RESERVATION_MENU_UNAVAILABLE" }
    const lines = []
    let total = 0
    const instanceKey = `res-${reservation._id}`
    for (const l of input) {
        const holdOf = (drink) => (drink ? false : !!l.hold)
        if (l.res.itemKey === "cover") {
            total += sp.pricePerPersonCents * l.qty
            lines.push({
                itemId: reservation._id, name: `Cubierto extra · ${sp.title}`, qty: l.qty, unitCents: sp.pricePerPersonCents, options: [], note: "",
                course: "menu", station: "", kind: "item", resRef: { reservationId: reservation._id, itemKey: "cover", extra: true },
            })
            for (const s of sp.steps) for (const i of s.items) {
                if (!i.perPerson) continue
                lines.push({
                    itemId: i.menuItemId || reservation._id, name: i.name, qty: l.qty, unitCents: 0, options: [], note: i.note || "",
                    course: i.drink ? "bebida" : "principal", station: i.station, kind: "item",
                    setRef: { instanceKey, setId: reservation._id, setName: sp.title, stepKey: s.key, stepName: s.name },
                    held: holdOf(i.drink), resRef: { reservationId: reservation._id, itemKey: i.key, extra: true },
                })
            }
            continue
        }
        const found = sp.steps.flatMap((s) => s.items).find((x) => x.key === l.res.itemKey)
        if (!found) return { error: "RESERVATION_MENU_UNAVAILABLE" }
        total += found.extraCents * l.qty
        lines.push({
            itemId: found.menuItemId || reservation._id, name: `${found.name} · extra`, qty: l.qty, unitCents: found.extraCents, options: [],
            note: l.note || "", course: found.drink ? "bebida" : "principal", station: found.station, kind: "item",
            held: holdOf(found.drink), resRef: { reservationId: reservation._id, itemKey: found.key, extra: true },
        })
    }
    return { lines, total }
}

// ═════════════════════════════════════════════════════════════════════════════
//  Equipos del local
// ═════════════════════════════════════════════════════════════════════════════
const needsSala = (req, res, next) =>
    (req.restaurant.modules || []).includes("sala") ? next() : res.status(403).json({ code: "MODULE_REQUIRED", module: "sala" })
const guards = [deviceLimiter, deviceAuth, requireStaff(SALA_ROLES), needsSala]
// Solo la pantalla de caja con Caja o el dueño adentro (una tablet de sala no puede, aunque mande el pedido a mano)
const deskOnly = (req, res, next) =>
    req.device.kind === "caja" && DESK_ROLES.includes(req.staff.role) ? next() : res.status(403).json({ code: "FORBIDDEN" })
const validRes = (req, res, next) => (OBJECT_ID.test(req.params.reservationId) ? next() : res.status(404).json({ code: "NOT_FOUND" }))
const actorOf = (req) => ({ id: new mongoose.Types.ObjectId(req.staff.id), name: req.staff.name })
const send = (res, r) => res.status(r.status).json(r.body)

// Clave del empleado con sesión en la caja
async function deskPin(req, res, pin) {
    if (!pinSchema.safeParse(pin).success) { bad(res); return false }
    const check = await checkEmployeePin(req.staff.id, req.device.tenantId, pin)
    if (!check.ok) { res.status(check.status).json(check.body); return false }
    return true
}

reservationRouter.get("/device/reservations", ...guards, deskOnly, async (req, res) => {
    const ymd = typeof req.query.date === "string" && YMD.test(req.query.date) ? req.query.date : null
    if (!ymd) return bad(res)
    try {
        return send(res, await dayList(deviceScope(req), ymd))
    } catch (error) {
        return fail(res, "Device reservations list", error)
    }
})

reservationRouter.post("/device/reservations", ...guards, deskOnly, async (req, res) => {
    const { pin, ...body } = req.body || {}
    const parsed = reservationIn.safeParse(body)
    if (!parsed.success) return bad(res)
    try {
        if (!(await deskPin(req, res, pin))) return
        const r = await createReservation(deviceScope(req), parsed.data, actorOf(req))
        if (r.status === 201) console.info(`Reserva · alta · ${r.body.reservation.date} ${r.body.reservation.time} · mesas ${r.body.reservation.tableLabels.join(",")} · por ${req.staff.name}`)
        return send(res, r)
    } catch (error) {
        return fail(res, "Device create reservation", error)
    }
})

reservationRouter.post("/device/reservations/:reservationId", ...guards, deskOnly, validRes, async (req, res) => {
    const { pin, ...body } = req.body || {}
    const parsed = reservationIn.safeParse(body)
    if (!parsed.success) return bad(res)
    try {
        if (!(await deskPin(req, res, pin))) return
        const r = await updateReservation(deviceScope(req), req.params.reservationId, parsed.data, actorOf(req))
        if (r.status === 200) console.info(`Reserva · edición · ${req.params.reservationId} · por ${req.staff.name}`)
        return send(res, r)
    } catch (error) {
        return fail(res, "Device update reservation", error)
    }
})

for (const [path, status] of [["cancel", "cancelada"], ["no-show", "no_vino"]]) {
    reservationRouter.post(`/device/reservations/:reservationId/${path}`, ...guards, deskOnly, validRes, async (req, res) => {
        if (!z.strictObject({ pin: pinSchema }).safeParse(req.body).success) return bad(res)
        try {
            if (!(await deskPin(req, res, req.body.pin))) return
            const r = await closeReservation(deviceScope(req), req.params.reservationId, status, actorOf(req))
            if (r.status === 200) console.info(`Reserva · ${status} · ${req.params.reservationId} · por ${req.staff.name}`)
            return send(res, r)
        } catch (error) {
            return fail(res, `Device reservation ${path}`, error)
        }
    })
}

// Sentar la reserva: abre la mesa con sus comensales y, si tiene menú especial,
// carga el cubierto y sus platos (bebidas en marcha, el resto en espera hasta "marchar").
// Sin transacciones: 1) la reserva pasa a sentada, 2) se abre la mesa (índice único),
// 3) se guarda la comanda, 4) se suma a la cuenta; si un paso choca, se deshace lo anterior.
const seatSchema = z.strictObject({ tableKey: z.string().regex(KEY).optional() })
reservationRouter.post("/device/reservations/:reservationId/seat", ...guards, validRes, async (req, res) => {
    const parsed = seatSchema.safeParse(req.body || {})
    if (!parsed.success) return bad(res)
    const ctx = deviceScope(req)
    try {
        const r = await Reservation.findOne({ _id: req.params.reservationId, ...ctx }).lean()
        if (!r) return res.status(404).json({ code: "NOT_FOUND" })
        if (r.status !== "confirmada") return res.status(409).json({ code: "RESERVATION_NOT_EDITABLE" })
        const now = Date.now()
        if (now < r.startAt.getTime() - SHOW_BEFORE_MS || now > r.endAt.getTime()) return res.status(409).json({ code: "SEAT_OUT_OF_TIME" })
        const tableKey = parsed.data.tableKey ?? r.tableKeys[0]
        const idx = r.tableKeys.indexOf(tableKey)
        if (idx < 0) return res.status(404).json({ code: "NOT_FOUND" })
        const tables = await planTables(ctx)
        const table = tables.get(tableKey)
        if (!table) return res.status(404).json({ code: "TABLE_NOT_FOUND" })
        const by = { id: req.staff.id, name: req.staff.name }

        // 1) Reserva → sentada (solo si sigue confirmada: dos camareros a la vez → uno gana)
        const claimed = await Reservation.findOneAndUpdate({ _id: r._id, ...ctx, status: "confirmada" }, { $set: { status: "sentada", seatedAt: new Date() } }, { returnDocument: "after" }).lean()
        if (!claimed) return res.status(409).json({ code: "RESERVATION_NOT_EDITABLE" })
        const undoClaim = () => Reservation.updateOne({ _id: r._id, status: "sentada" }, { $set: { status: "confirmada", seatedAt: null, sessionId: null } })

        // 2) Abrir la mesa
        let session
        try {
            session = await TableSession.create({
                ...ctx, tableKey, tableLabel: table.label, floorKey: table.floorKey, guests: r.guests,
                openedBy: by, openedAt: new Date(), reservationId: r._id,
            })
        } catch (error) {
            await undoClaim()
            if (error?.code === 11000) return res.status(409).json({ code: "TABLE_BUSY" })
            throw error
        }
        await Reservation.updateOne({ _id: r._id }, { $set: { sessionId: session._id } })

        // 3) y 4) Menú especial
        let order = null
        if (r.special) {
            const sp = r.special
            const instanceKey = `res-${r._id}`
            const lines = [{
                itemId: r._id, name: `Menú · ${sp.title}`, qty: r.guests, unitCents: sp.pricePerPersonCents, options: [], note: "",
                course: "menu", station: "", kind: "set", setRef: { instanceKey, setId: r._id, setName: sp.title },
                resRef: { reservationId: r._id },
            }]
            for (const s of sp.steps) for (const i of s.items) {
                lines.push({
                    itemId: i.menuItemId || r._id, name: i.name, qty: i.perPerson ? r.guests : i.qty, unitCents: 0, options: [],
                    note: i.note || "", course: i.drink ? "bebida" : "principal", station: i.station, kind: "item",
                    setRef: { instanceKey, setId: r._id, setName: sp.title, stepKey: s.key, stepName: s.name },
                    held: !i.drink, firedAt: i.drink ? new Date() : null, resRef: { reservationId: r._id, itemKey: i.key },
                })
            }
            const total = sp.pricePerPersonCents * r.guests
            const undoSession = () => TableSession.deleteOne({ _id: session._id, status: "open" })
            try {
                order = await Order.create({
                    ...ctx, sessionId: session._id, tableKey, clientOpId: `seat-${r._id}`, lines, totalCents: total, sentBy: by, deviceId: req.device._id,
                })
            } catch (error) {
                await undoSession()
                await undoClaim()
                throw error
            }
            const up = await TableSession.updateOne({ _id: session._id, status: "open" }, { $inc: { totalCents: total } })
            if (!up.matchedCount) {
                await Order.deleteOne({ _id: order._id })
                await undoSession()
                await undoClaim()
                return res.status(409).json({ code: "TABLE_CHANGED" })
            }
        }
        console.info(`Reserva · sentada · ${r._id} · mesa ${table.label} · por ${req.staff.name}`)
        return res.status(201).json({ tableKey, sessionId: String(session._id), withMenu: !!order })
    } catch (error) {
        return fail(res, "Device seat reservation", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Panel del dueño (/admin)
// ═════════════════════════════════════════════════════════════════════════════
const ownerActor = (req) => ({ id: req.owner.empId, name: req.owner.name })
async function ownerBranch(req, res) {
    const b = await Branch.findOne({ _id: req.params.branchId, tenantId: req.tenant.tenantId }).select("_id").lean()
    if (!b) { res.status(404).json({ code: "NOT_FOUND" }); return null }
    return { tenantId: req.tenant.tenantId, branchId: b._id }
}
// La reserva se busca con el restaurante del token: la de otro restaurante da 404
async function ownerReservationCtx(req, res) {
    const r = await Reservation.findOne({ _id: req.params.reservationId, tenantId: req.tenant.tenantId }).select("branchId").lean()
    if (!r) { res.status(404).json({ code: "NOT_FOUND" }); return null }
    return { tenantId: req.tenant.tenantId, branchId: r.branchId }
}

reservationRouter.get("/admin/branches/:branchId/reservations", ...ownerGuards, validId("branchId"), async (req, res) => {
    const ymd = typeof req.query.date === "string" && YMD.test(req.query.date) ? req.query.date : null
    if (!ymd) return bad(res)
    try {
        const ctx = await ownerBranch(req, res)
        if (!ctx) return
        res.set("Cache-Control", "no-store")
        return send(res, await dayList(ctx, ymd))
    } catch (error) {
        return fail(res, "Admin reservations list", error)
    }
})

reservationRouter.post("/admin/branches/:branchId/reservations", ...ownerGuards, validId("branchId"), ownerSign("reservas"), async (req, res) => {
    const parsed = reservationIn.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const ctx = await ownerBranch(req, res)
        if (!ctx) return
        const r = await createReservation(ctx, parsed.data, ownerActor(req))
        if (r.status === 201) await audit(req, "reservas", "ok", `alta reserva ${r.body.reservation.id} local ${ctx.branchId}`)
        return send(res, r)
    } catch (error) {
        return fail(res, "Admin create reservation", error)
    }
})

reservationRouter.put("/admin/reservations/:reservationId", ...ownerGuards, validRes, ownerSign("reservas"), async (req, res) => {
    const parsed = reservationIn.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const ctx = await ownerReservationCtx(req, res)
        if (!ctx) return
        const r = await updateReservation(ctx, req.params.reservationId, parsed.data, ownerActor(req))
        if (r.status === 200) await audit(req, "reservas", "ok", `edición reserva ${req.params.reservationId}`)
        return send(res, r)
    } catch (error) {
        return fail(res, "Admin update reservation", error)
    }
})

for (const [path, status] of [["cancel", "cancelada"], ["no-show", "no_vino"]]) {
    reservationRouter.post(`/admin/reservations/:reservationId/${path}`, ...ownerGuards, validRes, ownerSign("reservas"), async (req, res) => {
        if (!z.strictObject({}).safeParse(req.body || {}).success) return bad(res)
        try {
            const ctx = await ownerReservationCtx(req, res)
            if (!ctx) return
            const r = await closeReservation(ctx, req.params.reservationId, status, ownerActor(req))
            if (r.status === 200) await audit(req, "reservas", "ok", `${status} reserva ${req.params.reservationId}`)
            return send(res, r)
        } catch (error) {
            return fail(res, `Admin reservation ${path}`, error)
        }
    })
}

const settingsIn = z.strictObject({
    durationMin: z.number().int().min(30).max(720),
    specialDurationMin: z.number().int().min(30).max(720),
    noShowAlertMin: z.number().int().min(5).max(120),
    keepDays: z.number().int().min(1).max(365),
})
reservationRouter.put("/admin/branches/:branchId/reservation-settings", ...ownerGuards, validId("branchId"), ownerSign("reservas"), async (req, res) => {
    const parsed = settingsIn.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const b = await Branch.findOneAndUpdate(
            { _id: req.params.branchId, tenantId: req.tenant.tenantId },
            { $set: { reservations: parsed.data } },
            { returnDocument: "after", runValidators: true }
        ).select("reservations").lean()
        if (!b) return res.status(404).json({ code: "NOT_FOUND" })
        await audit(req, "reservas", "ok", `ajustes de reservas local ${b._id}`)
        return res.status(200).json({ settings: settingsOut(b) })
    } catch (error) {
        return fail(res, "Admin reservation settings", error)
    }
})

module.exports = reservationRouter
module.exports.planReservations = planReservations
module.exports.kitchenUpcoming = kitchenUpcoming
module.exports.sessionSpecial = sessionSpecial
module.exports.priceSpecialLines = priceSpecialLines
module.exports.utcToLocal = utcToLocal
module.exports.localToUtc = localToUtc