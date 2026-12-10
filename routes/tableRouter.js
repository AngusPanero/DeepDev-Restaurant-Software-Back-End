// ─────────────────────────────────────────────────────────────────────────────
// Mesas, comandas y cobros desde los equipos del local (/local).
//
// Mismas guardas que el resto de /device: equipo vinculado + pedido firmado
// (deviceAuth) + empleado con sesión en ESTE equipo (requireStaff). Local y
// restaurante salen SIEMPRE del equipo, nunca del body.
//
//   - Abrir mesa: atómico (índice único): dos camareros a la vez → 201 y 409.
//   - Comanda: lo que está en la vista previa del equipo no existe acá. Al
//     enviar, el back busca cada plato en la carta, valida extras y calcula
//     precios y total (lo que mande el front se ignora). clientOpId único:
//     la misma comanda reenviada se guarda una sola vez.
//   - Anular una línea y cobrar llevan la clave del empleado (plata).
//   - Recibo: imprimirlo deja la mesa "esperando cobro"; sumar algo después
//     pide confirmación (si no hay nada pagado) y la saca de ese estado.
//   - Caja (equipo tipo caja): cambia precios con su clave y motivo; cualquier
//     camarero puede cargar o mover desde esa pantalla firmando con SU clave.
//   - Mover líneas o comandas entre mesas: atómico por pasos, con deshacer.
//   - Cerrar: solo con todo cobrado. Primero se guarda la venta (permanente,
//     para métricas) y recién después se cierra la cuenta; comandas y cuenta
//     quedan 30 días y Mongo las borra solas (TTL).
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const mongoose = require("mongoose")
const { z } = require("zod")
const tableRouter = express.Router()

const FloorPlan = require("../models/FloorPlanSchema")
const Branch = require("../models/BranchSchema")
const Tenant = require("../models/TenantSchema")
const { MenuCategory, MenuItem, LANGUAGES } = require("../models/MenuItemSchema")
const MenuSet = require("../models/MenuSetSchema")
const TableSession = require("../models/TableSessionSchema")
const Order = require("../models/OrderSchema")
const Sale = require("../models/SaleSchema")
const Employee = require("../models/EmployeeSchema")
const { serverCurrency } = require("../models/TenantSchema")
const cloudinary = require("../utils/cloudinary")
// Cada opción con la URL de su foto (si el dueño le eligió una); la URL la arma el back
const variantImages = (i) => {
    const byKey = new Map((i.images || []).map((g) => [g.key, g]))
    return (i.modifierGroups || []).map((g) => ({
        ...g, options: (g.options || []).map(({ imageKey, ...o }) => ({ ...o, imageUrl: imageKey && byKey.has(imageKey) ? cloudinary.imageUrl(byKey.get(imageKey), "c_fill,w_320,h_240,f_auto,q_auto") : null })),
    }))
}
const { deviceAuth, requireStaff, deviceLimiter, checkEmployeePin, checkSigner, ONLINE_MS } = require("./deviceRouter")
const Device = require("../models/DeviceSchema")
const { loadPrintCtx, printTargetsFor, resolvePrinter } = require("../utils/printRouting")
const { recordConflict } = require("../models/DeviceOpSchema")
const Reservation = require("../models/ReservationSchema")
const { planReservations, sessionSpecial, priceSpecialLines } = require("./reservationRouter")
const Payment = require("../models/PaymentSchema")
const { reconcileSession, addEvent, pendingIs } = require("./stripeRouter")
// Club de fidelización: el cierre suma sellos y puntos (require diferido: loyaltyRouter no depende de este archivo)
const loyaltyHooks = () => require("./loyaltyRouter")

const { PAYMENT_METHODS, KEEP_DAYS } = TableSession
const ORDER_LIMITS = Order.LIMITS
const VOID_REASONS = Order.VOID_REASONS
const PRICE_REASONS = Order.PRICE_REASONS
const SALA_ROLES = ["camarero", "encargado", "caja", "admin"]
const PRICE_ROLES = ["caja", "admin"] // cambiar precios: solo desde el equipo de caja
const MAX_UNIT_CENTS = 99_999_999
const OBJECT_ID = /^[a-f0-9]{24}$/i
const TABLE_KEY = /^[a-z0-9-]{1,24}$/
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const MAX_TIP_CENTS = 50_000_000
const INSTANCE_KEY = /^[a-z0-9-]{4,36}$/
// Mesa abierta sin nada cargado: se libera sola pasados 3 min (desde que se abrió o desde
// el último aviso de "sigo armando" del equipo). Se revisa al leer las mesas, como mucho
// cada 15 s por local, así no hace falta un proceso aparte.
const IDLE_EMPTY_MS = 3 * 60 * 1000
const SWEEP_EVERY_MS = 15 * 1000
const lastSweep = new Map()
const keepUntil = () => new Date(Date.now() + KEEP_DAYS * 24 * 60 * 60 * 1000)

// ─── Guardas ──────────────────────────────────────────────────────────────────
const needsSala = (req, res, next) =>
    (req.restaurant.modules || []).includes("sala") ? next() : res.status(403).json({ code: "MODULE_REQUIRED", module: "sala" })
const guards = [deviceLimiter, deviceAuth, requireStaff(SALA_ROLES), needsSala]

const validTable = (req, res, next) => (TABLE_KEY.test(req.params.tableKey) ? next() : res.status(404).json({ code: "NOT_FOUND" }))
const validIds = (...names) => (req, res, next) =>
    names.every((n) => OBJECT_ID.test(req.params[n])) ? next() : res.status(404).json({ code: "NOT_FOUND" })
const bad = (res) => res.status(400).json({ code: "VALIDATION_ERROR" })
const fail = (res, label, error) => {
    console.error(`${label} 🔴`, error?.message)
    return res.status(500).json({ code: "INTERNAL_ERROR" })
}
const who = (req) => ({ id: req.staff.id, name: req.staff.name })
const scope = (req) => ({ tenantId: req.device.tenantId, branchId: req.device.branchId })

// Texto libre del camarero: sin caracteres de control (en un ticket ESC/POS
// sirven para abrir el cajón o cortar el papel), recortado.
const cleanText = (max) => z.string().max(max * 2)
    .transform((v) => v.replace(/[\u0000-\u001F\u007F-\u009F]/g, " ").replace(/\s+/g, " ").trim().slice(0, max))
const pinSchema = z.string().regex(/^\d{4,6}$/)

// Mesas que existen en el plano de este local
async function planTables(req) {
    const plan = await FloorPlan.findOne(scope(req)).select("floors").lean()
    const map = new Map()
    for (const f of plan?.floors || []) for (const t of f.tables || []) map.set(t.key, { label: t.label, floorKey: f.key, seats: t.seats })
    return { floors: plan?.floors || [], map }
}
const openSession = (req) => TableSession.findOne({ ...scope(req), tableKey: req.params.tableKey, status: "open" })
const firstName = (names, langs) => [...langs, ...LANGUAGES].map((l) => names?.[l]).find(Boolean) || "—"

// ¿El menú se ofrece ahora en este local? (días y horario en la hora del LOCAL)
function setAvailableNow(set, timezone) {
    const parts = new Intl.DateTimeFormat("en-GB", { timeZone: timezone || "UTC", weekday: "short", hour: "2-digit", minute: "2-digit", hourCycle: "h23" })
        .formatToParts(new Date())
    const wd = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 }[parts.find((p) => p.type === "weekday")?.value]
    const now = `${parts.find((p) => p.type === "hour")?.value}:${parts.find((p) => p.type === "minute")?.value}`
    if (!(set.days || []).includes(wd)) {
        // Un horario que cruza la medianoche (20:00–01:00) sigue valiendo de madrugada del día siguiente
        if (!(set.from && set.to && set.to <= set.from && (set.days || []).includes((wd + 6) % 7) && now < set.to)) return false
        return true
    }
    if (!set.from || !set.to) return true
    return set.from < set.to ? now >= set.from && now < set.to : now >= set.from || now < set.to
}
const branchSetsFilter = (tenantId, branchId) => ({ tenantId, active: true, $or: [{ branchIds: { $size: 0 } }, { branchIds: branchId }] })

const sessionOut = (s) => s && ({
    id: String(s._id), tableKey: s.tableKey, tableLabel: s.tableLabel, guests: s.guests,
    totalCents: s.totalCents, paidCents: s.paidCents, tipCents: s.tipCents,
    openedAt: s.openedAt, openedBy: s.openedBy?.name ?? "", openedById: s.openedBy?.id ? String(s.openedBy.id) : null, touchedAt: s.touchedAt ?? null,
    reservationId: s.reservationId ? String(s.reservationId) : null,
    floorKey: s.floorKey || null,
    idleReleaseMs: IDLE_EMPTY_MS,
    payments: (s.payments || []).map((p) => ({
        id: String(p._id), method: p.method, amountCents: p.amountCents, tipCents: p.tipCents, at: p.at, by: p.by?.name ?? "",
        paymentId: p.paymentId ? String(p.paymentId) : null, refundedCents: p.refundedCents || 0,
    })),
    pendingCents: s.pendingCents || 0, // QR de Stripe esperando pago
    // Club: cliente vinculado (solo el nombre corto) y descuento (totalCents ya lo trae restado)
    club: s.club ? { name: s.club.name || "", linkedBy: s.club.linkedBy?.name ?? "" } : null,
    discount: s.discount ? { kind: s.discount.kind, label: s.discount.label, amountCents: s.discount.amountCents, points: s.discount.points || 0, by: s.discount.by?.name ?? "" } : null,
    grossCents: s.totalCents + (s.discount?.amountCents || 0),
    billRequest: s.billRequest ? { method: s.billRequest.method ?? null, at: s.billRequest.at, by: s.billRequest.by?.name ?? "", printCount: s.billRequest.printCount || 0 } : null,
})
const orderOut = (o) => ({
    id: String(o._id), sentAt: o.createdAt ?? o._id.getTimestamp(), sentBy: o.sentBy?.name ?? "", totalCents: o.totalCents,
    lines: o.lines.map((l) => ({
        id: String(l._id), itemId: String(l.itemId), name: l.name, qty: l.qty, unitCents: l.unitCents, note: l.note,
        options: l.options.map((op) => ({ name: op.name, deltaCents: op.deltaCents })), course: l.course,
        kind: l.kind || "item",
        set: l.setRef ? { instanceKey: l.setRef.instanceKey, setName: l.setRef.setName, stepKey: l.setRef.stepKey, stepName: l.setRef.stepName } : null,
        held: !!l.held, firedAt: l.firedAt ?? null,
        served: l.served ? { at: l.served.at, by: l.served.by?.name ?? "" } : null,
        voidedQty: l.voidedQty || 0,
        voids: (l.voids || []).map((v) => ({ qty: v.qty, reason: v.reason, at: v.at, by: v.by?.name ?? "" })),
        voided: l.voided ? { at: l.voided.at, by: l.voided.by?.name ?? "", reason: l.voided.reason } : null,
        priceChanges: (l.priceChanges || []).map((c) => ({ fromCents: c.fromCents, toCents: c.toCents, reason: c.reason, at: c.at, by: c.by?.name ?? "" })),
        moves: (l.moves || []).map((m) => ({ qty: m.qty, toTableLabel: m.toTableLabel, at: m.at, by: m.by?.name ?? "" })),
        movedFrom: l.movedFrom ? { tableLabel: l.movedFrom.tableLabel } : null,
        kitchen: l.kitchen ? { status: l.kitchen.status, at: l.kitchen.at } : null,
        // Menú especial de una reserva: solo Caja o el dueño lo quitan
        special: l.resRef ? (l.resRef.extra ? "extra" : "menu") : null,
        station: l.kind === "set" ? null : l.station === "barra" ? "barra" : "cocina",
    })),
    movedFrom: o.movedFrom ? { tableLabel: o.movedFrom.tableLabel } : null,
    reprints: (o.reprints || []).map((r) => ({ stations: r.stations, at: r.at, by: r.by?.name ?? "" })),
    print: (o.printTargets || []).map((t) => ({ station: t.station, printerName: t.printerName, how: t.how })),
    duplicateConfirmed: !!o.duplicateConfirmed,
})

// Platos agotados en este local (ids): los equipos los actualizan sin recargar la carta
async function soldOutIds(sc) {
    const list = await MenuItem.find({ tenantId: sc.tenantId, soldOutIn: sc.branchId }).select("_id").limit(500).lean()
    return list.map((i) => String(i._id))
}

// ═════════════════════════════════════════════════════════════════════════════
//  Lectura: mesas del local y carta disponible
// ═════════════════════════════════════════════════════════════════════════════
async function sweepEmptyTables(req) {
    const key = String(req.device.branchId)
    const now = Date.now()
    if (now - (lastSweep.get(key) || 0) < SWEEP_EVERY_MS) return
    lastSweep.set(key, now)
    const cutoff = new Date(now - IDLE_EMPTY_MS)
    // Una reserva sentada no se libera sola (los clientes ya están en la mesa)
    const idle = { status: "open", totalCents: 0, paidCents: 0, discount: null, reservationId: null, openedAt: { $lt: cutoff }, $or: [{ touchedAt: null }, { touchedAt: { $lt: cutoff } }] }
    const found = await TableSession.find({ ...scope(req), ...idle }).select("_id tableKey").limit(50).lean()
    for (const t of found) {
        // Si alguna vez tuvo una comanda (aunque se haya anulado) no se toca: queda para liberarla a mano
        if (await Order.countDocuments({ sessionId: t._id })) continue
        // Atómico: solo si sigue vacía y sin actividad (si justo entra una comanda, esa gana)
        const r = await TableSession.deleteOne({ _id: t._id, ...idle })
        if (r.deletedCount) console.info(`Mesa ${t.tableKey} liberada sola: 3 min abierta sin nada cargado`)
    }
}
tableRouter.get("/device/tables", ...guards, async (req, res) => {
    try {
        await sweepEmptyTables(req).catch((e) => console.error("Barrido de mesas vacías 🔴", e?.message))
        const [{ floors }, sessions] = await Promise.all([
            planTables(req),
            TableSession.find({ ...scope(req), status: "open" }).select("tableKey tableLabel guests totalCents paidCents openedAt openedBy touchedAt billRequest reservationId discount club").limit(300).lean(),
        ])
        // Reservas que vienen (desde 3 h antes) y las sentadas: estado de la mesa en el plano
        const [reservations, soldOut] = await Promise.all([planReservations(scope(req), sessions.map((x) => x._id)), soldOutIds(scope(req))])
        // Últimas comandas enviadas (no las que vienen de mover): la caja avisa con sonido las nuevas.
        // "mine" = la envió este mismo equipo (no suena).
        const labels = new Map(sessions.map((x) => [String(x._id), x.tableLabel]))
        const recent = sessions.length
            ? await Order.find({ ...scope(req), sessionId: { $in: sessions.map((x) => x._id) }, movedFrom: null })
                .select("_id createdAt sessionId deviceId").sort({ createdAt: -1 }).limit(8).lean()
            : []
        const recentOrders = recent.map((o) => ({
            id: String(o._id), at: o.createdAt, tableLabel: labels.get(String(o.sessionId)) ?? "", mine: String(o.deviceId) === String(req.device._id),
        }))
        return res.status(200).json({ currency: serverCurrency(), floors, sessions: sessions.map(sessionOut), recentOrders, reservations, soldOut, now: new Date() })
    } catch (error) {
        return fail(res, "Device tables", error)
    }
})

// Lo que cocina / barra marcó como listo y todavía no se sirvió: el aviso del camarero.
// Le llega a quien abrió la mesa o mandó la comanda. Pasa a ser "para cualquiera"
// (les llega y les suena a todos los camareros conectados) cuando:
//   - ninguno de los dos es camarero (la abrió y la mandó el encargado, la caja o el dueño), o
//   - los camareros a cargo no están conectados: sin turno abierto en ningún equipo, o su
//     equipo no habló con el servidor en los últimos 70 s (apagado, bloqueado, sin red).
// En cuanto uno lo marca como servido desaparece para todos (el estado está en la comanda).
// Si el camarero a cargo vuelve, el aviso vuelve a ser solo suyo.
const READY_WINDOW_MS = 45 * 60 * 1000
tableRouter.get("/device/ready", ...guards, async (req, res) => {
    try {
        const me = new mongoose.Types.ObjectId(req.staff.id)
        const sessions = await TableSession.find({ ...scope(req), status: "open" }).select("_id tableKey tableLabel openedBy").limit(300).lean()
        if (!sessions.length) return res.status(200).json({ ready: [], out: [], soldOut: await soldOutIds(scope(req)) })
        const mine = new Set(sessions.filter((x) => String(x.openedBy?.id) === String(me)).map((x) => String(x._id)))
        const label = new Map(sessions.map((x) => [String(x._id), x]))
        const since = Date.now() - READY_WINDOW_MS
        const orders = await Order.find({ ...scope(req), sessionId: { $in: sessions.map((x) => x._id) }, "lines.kitchen.status": { $in: ["listo", "sin_stock"] } })
            .select("_id sessionId sentBy lines").limit(300).lean()

        // Quiénes son camareros (entre los que abrieron mesas o mandaron estas comandas). Solo
        // hace falta si el que pregunta es camarero: los avisos "para cualquiera" son para ellos.
        let waiters = null
        let online = new Set()
        if (req.staff.role === "camarero" && orders.length) {
            const ids = new Set()
            for (const o of orders) {
                if (o.sentBy?.id) ids.add(String(o.sentBy.id))
                const opener = label.get(String(o.sessionId))?.openedBy?.id
                if (opener) ids.add(String(opener))
            }
            const list = await Employee.find({ _id: { $in: [...ids] }, tenantId: req.device.tenantId, role: "camarero" }).select("_id").lean()
            waiters = new Set(list.map((e) => String(e._id)))
            // De esos camareros, cuáles tienen hoy un turno abierto en un equipo de este local que sigue vivo
            if (waiters.size) {
                const now = new Date()
                const live = await Device.find({
                    tenantId: req.device.tenantId, branchId: req.device.branchId, status: "active",
                    "staffSession.employeeId": { $in: [...waiters].map((id) => new mongoose.Types.ObjectId(id)) },
                    "staffSession.expiresAt": { $gt: now },
                    lastSeenAt: { $gte: new Date(now.getTime() - ONLINE_MS) },
                }).select("+staffSession").limit(100).lean()
                online = new Set(live.map((d) => String(d.staffSession.employeeId)))
            }
            online.add(String(me)) // el que pregunta está conectado, aunque su latido no se haya guardado todavía
        }
        const isWaiter = (id) => !!id && !!waiters?.has(String(id))
        const isOnline = (id) => isWaiter(id) && online.has(String(id))

        const ready = []
        const out = [] // "No hay": cocina avisa que un plato pedido no se puede hacer (hasta que se anule)
        for (const o of orders) {
            const t = label.get(String(o.sessionId))
            const own = mine.has(String(o.sessionId)) || String(o.sentBy?.id) === String(me)
            // Para cualquiera: ningún camarero a cargo (abrió la mesa o mandó la comanda) está conectado.
            // Cubre también el caso de que ninguno de los dos sea camarero.
            const shared = !own && waiters !== null && !isOnline(t?.openedBy?.id) && !isOnline(o.sentBy?.id)
            // Por qué: "offline" si había un camarero a cargo pero no está; si no, la mesa es del encargado / caja
            const offline = shared ? [t?.openedBy, o.sentBy].filter((x) => isWaiter(x?.id)).map((x) => x.name).filter(Boolean) : []
            if (!own && !shared) continue
            for (const l of o.lines) {
                if (l.voided || activeQty(l) <= 0 || l.kind === "set") continue
                const item = {
                    id: String(l._id), orderId: String(o._id), tableKey: t.tableKey, tableLabel: t.tableLabel, name: l.name, qty: activeQty(l), at: l.kitchen?.at,
                    ...(shared ? { shared: true, sentBy: o.sentBy?.name ?? "", ...(offline.length ? { offline: [...new Set(offline)] } : {}) } : {}),
                }
                if (l.kitchen?.status === "sin_stock") { out.push({ ...item, by: l.kitchen.by?.name ?? "" }); continue }
                if (l.kitchen?.status !== "listo" || l.served) continue
                if (new Date(l.kitchen.at).getTime() < since) continue
                ready.push(item)
            }
        }
        ready.sort((a, b) => new Date(a.at) - new Date(b.at))
        out.sort((a, b) => new Date(a.at) - new Date(b.at))
        return res.status(200).json({ ready: ready.slice(0, 60), out: out.slice(0, 60), soldOut: await soldOutIds(scope(req)) })
    } catch (error) {
        return fail(res, "Device ready", error)
    }
})

tableRouter.get("/device/menu", ...guards, async (req, res) => {
    try {
        const { tenantId, branchId } = scope(req)
        const [branch, categories, items, sets, printing] = await Promise.all([
            Branch.findOne({ _id: branchId, tenantId }).select("languages timezone").lean(),
            MenuCategory.find({ tenantId, active: true }).sort({ position: 1 }).limit(60).lean(),
            MenuItem.find({ tenantId, active: true, $or: [{ branchIds: { $size: 0 } }, { branchIds: branchId }] }).sort({ position: 1 }).limit(500).lean(),
            MenuSet.find(branchSetsFilter(tenantId, branchId)).sort({ position: 1 }).limit(30).lean(),
            loadPrintCtx(tenantId, branchId),
        ])
        const catIds = new Set(categories.map((c) => String(c._id)))
        const itemIds = new Set(items.filter((i) => catIds.has(String(i.categoryId))).map((i) => String(i._id)))
        return res.status(200).json({
            currency: serverCurrency(),
            languages: (branch?.languages || []).filter((l) => LANGUAGES.includes(l)),
            categories: categories.map((c) => ({ id: String(c._id), names: c.names })),
            items: items.filter((i) => catIds.has(String(i.categoryId))).map((i) => ({
                id: String(i._id), categoryId: String(i.categoryId), names: i.names, descriptions: i.descriptions || {},
                priceCents: i.priceCents, course: i.course, allergens: i.allergens || [], diet: i.diet || {},
                modifierGroups: variantImages(i), imageUrl: cloudinary.imageUrl(i.image, "c_fill,w_480,h_360,f_auto,q_auto"),
                soldOut: (i.soldOutIn || []).some((b) => String(b) === String(branchId)), station: i.station || "cocina",
            })),
            // Menús por pasos: solo con los platos que hoy se pueden pedir; availableNow según días y horario del local
            sets: sets.map((st) => ({
                id: String(st._id), names: st.names, descriptions: st.descriptions || {}, priceCents: st.priceCents,
                days: st.days, from: st.from, to: st.to, availableNow: setAvailableNow(st, branch?.timezone),
                steps: st.steps.map((sp) => ({ key: sp.key, names: sp.names, min: sp.min, max: sp.max, itemIds: sp.itemIds.map(String).filter((id) => itemIds.has(id)) })),
            })),
            // Comanderas del local y sus reglas: el equipo muestra "Se imprime en…" antes de enviar
            // (solo nombre, estación y plantas: nada de claves ni estado técnico)
            printing,
        })
    } catch (error) {
        return fail(res, "Device menu", error)
    }
})

// Una mesa: su cuenta abierta (si hay) con todas las comandas
tableRouter.get("/device/tables/:tableKey", ...guards, validTable, async (req, res) => {
    try {
        await sweepEmptyTables(req).catch((e) => console.error("Barrido de mesas vacías 🔴", e?.message))
        let session = await openSession(req).lean()
        if (!session) return res.status(200).json({ session: null, orders: [] })
        // QR vencido sin webhook: se le pregunta a Stripe antes de mostrar la cuenta
        if (session.pendingCents) {
            await reconcileSession(session._id).catch((e) => console.error("Conciliar QR 🔴", e?.message))
            session = (await openSession(req).lean()) || session
        }
        const [orders, reservation] = await Promise.all([
            Order.find({ ...scope(req), sessionId: session._id }).sort({ createdAt: 1 }).limit(200).lean(),
            sessionSpecial(scope(req), session.reservationId),
        ])
        return res.status(200).json({ session: sessionOut(session), orders: orders.map(orderOut), reservation })
    } catch (error) {
        return fail(res, "Device table", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Abrir mesa
// ═════════════════════════════════════════════════════════════════════════════
const openSchema = z.strictObject({ guests: z.number().int().min(1).max(50), clientOpId: z.string().regex(UUID).optional() })

tableRouter.post("/device/tables/:tableKey/open", ...guards, validTable, async (req, res) => {
    const parsed = openSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const { map } = await planTables(req)
        const table = map.get(req.params.tableKey)
        if (!table) return res.status(404).json({ code: "NOT_FOUND" })
        try {
            const s = await TableSession.create({
                ...scope(req), tableKey: req.params.tableKey, tableLabel: table.label, floorKey: table.floorKey,
                guests: parsed.data.guests, openedBy: who(req), openedAt: req.offline?.at ?? new Date(),
                openOpId: parsed.data.clientOpId ?? null,
            })
            // No impide abrir: si hay una reserva en la próxima hora (o ya pasada su hora), se avisa hasta cuándo
            const soon = await Reservation.findOne({
                ...scope(req), status: "confirmada", tableKeys: req.params.tableKey,
                startAt: { $lte: new Date(Date.now() + 60 * 60 * 1000) }, endAt: { $gt: new Date() },
            }).sort({ startAt: 1 }).select("startAt guests name special.title").lean()
            const upcoming = soon ? { startAt: soon.startAt, guests: soon.guests, name: soon.name, special: soon.special?.title ?? null } : null
            return res.status(201).json({ session: sessionOut(s), upcoming })
        } catch (error) {
            if (error?.code !== 11000) throw error
            // La misma apertura que vuelve a llegar (se cortó antes de la respuesta): es esta cuenta
            if (parsed.data.clientOpId) {
                const same = await openSession(req).lean()
                if (same && same.openOpId === parsed.data.clientOpId) return res.status(200).json({ session: sessionOut(same), duplicate: true })
            }
            // Sin internet, la misma mesa se abrió en dos equipos: se junta todo en la cuenta que ya está
            if (req.offline) {
                const cur = await openSession(req).lean()
                if (cur) {
                    await recordConflict(req, {
                        kind: "table_merged", clientOpId: parsed.data.clientOpId ?? null, tableKey: req.params.tableKey, tableLabel: table.label,
                        summary: `La mesa ${table.label} se abrió en dos equipos sin internet. Quedó una sola cuenta (abierta por ${cur.openedBy?.name || "otro equipo"}) y se suma todo ahí. Revisá los comensales: ${cur.guests} y ${parsed.data.guests}.`,
                        by: who(req),
                    })
                    return res.status(200).json({ session: sessionOut(cur), merged: true })
                }
            }
            return res.status(409).json({ code: "TABLE_BUSY" })
        }
    } catch (error) {
        return fail(res, "Device open table", error)
    }
})

// "Sigo armando la comanda": el equipo lo avisa mientras tiene algo en la vista
// previa de una mesa todavía vacía, así no se libera sola en el medio. Sin clave.
tableRouter.post("/device/tables/:tableKey/touch", ...guards, validTable, async (req, res) => {
    try {
        const r = await TableSession.updateOne({ ...scope(req), tableKey: req.params.tableKey, status: "open" }, { $set: { touchedAt: new Date() } })
        if (!r.matchedCount) return res.status(409).json({ code: "TABLE_NOT_OPEN" })
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Device touch table", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Enviar comanda
// ═════════════════════════════════════════════════════════════════════════════
const lineSchema = z.strictObject({
    itemId: z.string().regex(OBJECT_ID),
    qty: z.number().int().min(1).max(ORDER_LIMITS.qty),
    options: z.array(z.strictObject({
        groupKey: z.string().regex(TABLE_KEY),
        optionKeys: z.array(z.string().regex(TABLE_KEY)).max(20),
    })).max(10).default([]),
    note: cleanText(ORDER_LIMITS.note).optional(),
    hold: z.boolean().optional(), // en espera hasta "marchar"
    set: z.strictObject({ instanceKey: z.string().regex(INSTANCE_KEY), setId: z.string().regex(OBJECT_ID), stepKey: z.string().regex(TABLE_KEY) }).optional(),
    // Extra del menú especial de la reserva sentada: un plato de ese menú o "cover" (cubierto extra)
    res: z.strictObject({ itemKey: z.string().regex(TABLE_KEY) }).optional(),
}).refine((l) => !l.res || (!l.set && !l.options.length), "Extra de reserva")
// Firma de otra persona desde la caja: { employeeId, pin } (solo en equipos de caja)
const signerSchema = z.strictObject({ employeeId: z.string().regex(OBJECT_ID), pin: pinSchema })
const orderSchema = z.strictObject({
    clientOpId: z.string().regex(UUID),
    lines: z.array(lineSchema).min(1).max(ORDER_LIMITS.lines),
    signer: signerSchema.optional(),
    // Ya se imprimió el recibo y no hay nada pagado: hay que confirmar para sumar (la mesa sale de "esperando cobro")
    confirmPending: z.boolean().default(false),
    // Se avisó que parecía repetida y quien envía confirma que es otra ronda
    confirmDuplicate: z.boolean().default(false),
    // Cuenta que veía el equipo al cargarla (sin internet): si la mesa ya es otra cuenta, no se suma sola
    sessionId: z.string().regex(OBJECT_ID).optional(),
    // Destino elegido a mano para esta comanda (solo cambia a qué comandera va cada estación)
    print: z.array(z.strictObject({ station: z.enum(["cocina", "barra"]), printerId: z.string().regex(OBJECT_ID) })).max(2).optional(),
})

// ─────────────────────────────────────────────────────────────────────────────
// Pedidos repetidos: lo mismo a la misma mesa hace poco (el cliente se lo pidió a
// dos camareros). Se compara línea por línea: mismo producto con las mismas
// opciones, o el mismo menú. Los platos de adentro de un menú no cuentan solos.
// ─────────────────────────────────────────────────────────────────────────────
const DUP_DEFAULT_MIN = 5
const lineSig = (l) => {
    if (l.kind === "set") return `set:${String(l.setRef?.setId ?? l.itemId)}`
    if (l.setRef) return null
    const opts = (l.options || []).map((o) => `${o.groupKey}.${o.optionKey}`).sort().join(",")
    return `item:${String(l.itemId)}|${opts}`
}
async function findRepeats({ tenantId, sessionId, lines, windowMin, skip, excludeOrderId }) {
    const since = new Date(Date.now() - windowMin * 60_000)
    const recent = await Order.find({ tenantId, sessionId, createdAt: { $gte: since }, ...(excludeOrderId ? { _id: { $ne: excludeOrderId } } : {}) })
        .select("lines sentBy createdAt").sort({ createdAt: -1 }).limit(30).lean()
    const prev = new Map()
    for (const o of recent) {
        for (const l of o.lines) {
            const sig = lineSig(l)
            const q = activeQty(l)
            if (!sig || q <= 0) continue
            const p = prev.get(sig) || { qty: 0, at: o.createdAt, by: o.sentBy?.name ?? "" }
            p.qty += q
            if (o.createdAt > p.at) { p.at = o.createdAt; p.by = o.sentBy?.name ?? "" }
            prev.set(sig, p)
        }
    }
    const out = new Map()
    for (const l of lines) {
        const sig = lineSig(l)
        if (!sig || skip(l)) continue
        const p = prev.get(sig)
        if (!p) continue
        const cur = out.get(sig) || { sig, name: l.name, qty: 0, prevQty: p.qty, minutesAgo: Math.max(0, Math.floor((Date.now() - new Date(p.at).getTime()) / 60_000)), by: p.by }
        cur.qty += l.qty
        out.set(sig, cur)
    }
    return [...out.values()].slice(0, 20)
}

// Quién hace la acción: el empleado con sesión en el equipo o, desde la caja,
// quien firma con su propia clave. En tablets de sala no se acepta firma ajena.
async function actorFor(req, signer) {
    if (!signer) return { ok: true, who: who(req) }
    if (req.device.kind !== "caja") return { ok: false, status: 403, body: { code: "FORBIDDEN" } }
    return checkSigner(req, signer.employeeId, signer.pin)
}

// Precio de cada línea desde la carta. Devuelve { lines, total } o { error }.
// Los platos de un menú van a precio 0 (+ suplementos de sus extras) y el menú
// entra como una línea propia con su precio cerrado, delante de sus platos.
function priceLines(input, itemsById, langs, setsById) {
    const lines = []
    let total = 0
    const instances = new Map() // instanceKey → { set, lines: [] }
    for (const l of input) {
        if (!l.set) continue
        const set = setsById.get(l.set.setId)
        if (!set) return { error: "SET_UNAVAILABLE" }
        const inst = instances.get(l.set.instanceKey) || { set, lines: [] }
        if (String(inst.set._id) !== String(set._id)) return { error: "INVALID_SET" }
        if (l.qty !== 1) return { error: "INVALID_SET" }
        inst.lines.push(l)
        instances.set(l.set.instanceKey, inst)
    }
    if (instances.size > ORDER_LIMITS.setsPerOrder) return { error: "INVALID_SET" }
    // Cada menú pedido: cada paso entre su mínimo y su máximo, y solo con sus platos
    for (const { set, lines: ls } of instances.values()) {
        for (const step of set.steps) {
            const chosen = ls.filter((x) => x.set.stepKey === step.key)
            if (chosen.length < step.min || chosen.length > step.max) return { error: "INVALID_SET" }
            if (chosen.some((x) => !step.itemIds.some((id) => String(id) === x.itemId))) return { error: "INVALID_SET" }
        }
        if (ls.some((x) => !set.steps.some((st) => st.key === x.set.stepKey))) return { error: "INVALID_SET" }
    }
    const headerDone = new Set()
    for (const l of input) {
        if (l.set && !headerDone.has(l.set.instanceKey)) {
            headerDone.add(l.set.instanceKey)
            const { set } = instances.get(l.set.instanceKey)
            total += set.priceCents
            lines.push({
                itemId: set._id, name: firstName(set.names, langs), qty: 1, unitCents: set.priceCents, options: [], note: "",
                course: "menu", station: "", kind: "set",
                setRef: { instanceKey: l.set.instanceKey, setId: set._id, setName: firstName(set.names, langs) },
            })
        }
        const item = itemsById.get(l.itemId)
        if (!item) return { error: "ITEM_UNAVAILABLE" }
        // Agotado (lo marcó cocina o barra): no se puede pedir aunque el equipo no se haya enterado todavía
        if (item.soldOutHere) return { error: "ITEM_SOLD_OUT", itemName: firstName(item.names, langs) }
        const chosen = new Map()
        for (const o of l.options) {
            if (chosen.has(o.groupKey)) return { error: "INVALID_OPTIONS" }
            chosen.set(o.groupKey, [...new Set(o.optionKeys)])
        }
        const groups = item.modifierGroups || []
        if ([...chosen.keys()].some((k) => !groups.some((g) => g.key === k))) return { error: "INVALID_OPTIONS" }
        const options = []
        const set = l.set ? instances.get(l.set.instanceKey).set : null
        let unit = set ? 0 : item.priceCents
        for (const g of groups) {
            const keys = chosen.get(g.key) || []
            if (keys.length < g.min || keys.length > g.max) return { error: "INVALID_OPTIONS" }
            for (const k of keys) {
                const opt = g.options.find((x) => x.key === k)
                if (!opt) return { error: "INVALID_OPTIONS" }
                unit += opt.priceDeltaCents || 0
                options.push({ groupKey: g.key, optionKey: k, name: firstName(opt.names, langs), deltaCents: opt.priceDeltaCents || 0 })
            }
        }
        unit = Math.max(0, unit)
        total += unit * l.qty
        const step = set ? set.steps.find((st) => st.key === l.set.stepKey) : null
        lines.push({
            itemId: item._id, name: firstName(item.names, langs), qty: l.qty, unitCents: unit, options,
            note: l.note || "", course: item.course, station: item.station, kind: "item",
            setRef: set ? { instanceKey: l.set.instanceKey, setId: set._id, setName: firstName(set.names, langs), stepKey: step.key, stepName: firstName(step.names, langs) } : null,
            // Las bebidas de un menú salen siempre al enviar: el back lo impone aunque el equipo mande "en espera"
            held: set && item.course === "bebida" ? false : !!l.hold,
        })
    }
    return { lines, total }
}

tableRouter.post("/device/tables/:tableKey/orders", ...guards, validTable, async (req, res) => {
    const parsed = orderSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    const { clientOpId, lines: input, signer, confirmPending, confirmDuplicate, sessionId: expected, print: printOverrides = [] } = parsed.data
    const { tenantId, branchId } = scope(req)
    try {
        // Reenvío de la misma comanda (corte de wifi): se devuelve la ya guardada
        const again = await Order.findOne({ tenantId, clientOpId }).lean()
        if (again) {
            if (String(again.branchId) !== String(branchId) || again.tableKey !== req.params.tableKey) return res.status(409).json({ code: "DUPLICATE_OPERATION" })
            return res.status(200).json({ order: orderOut(again), duplicate: true })
        }

        const session = await openSession(req).select("_id billRequest paidCents totalCents reservationId floorKey orderRev tableLabel").lean()
        if (!session) return res.status(409).json({ code: "TABLE_NOT_OPEN" })
        // La comanda se cargó para una cuenta que ya no es la de la mesa (se cobró y se abrió otra)
        if (expected && String(session._id) !== expected) return res.status(409).json({ code: "SESSION_CHANGED" })
        // Sin internet ya no hay a quién preguntarle: se suma y queda para revisar
        const lateAfterReceipt = !!(req.offline && session.billRequest && session.paidCents === 0)
        // Recibo entregado y nada pagado: avisar antes de sumar (lo valida el back para todos los equipos)
        if (session.billRequest && session.paidCents === 0 && !confirmPending && !req.offline) {
            return res.status(409).json({ code: "BILL_PENDING", printedAt: session.billRequest.printedAt ?? session.billRequest.at, totalCents: session.totalCents })
        }
        const actor = await actorFor(req, signer)
        if (!actor.ok) return res.status(actor.status).json(actor.body)

        // Extras del menú especial: precio de la reserva sentada en ESTA mesa (si no hay, no se pueden pedir)
        const resInput = input.filter((l) => l.res)
        const cartaInput = input.filter((l) => !l.res)
        let resPriced = { lines: [], total: 0 }
        if (resInput.length) {
            const reservation = session.reservationId
                ? await Reservation.findOne({ _id: session.reservationId, tenantId, branchId, status: "sentada" }).select("special").lean()
                : null
            resPriced = priceSpecialLines(resInput, reservation)
            if (resPriced.error) return res.status(409).json({ code: resPriced.error })
        }
        const ids = [...new Set(cartaInput.map((l) => l.itemId))]
        const setIds = [...new Set(cartaInput.filter((l) => l.set).map((l) => l.set.setId))]
        const [items, branch, activeCats, sets] = await Promise.all([
            MenuItem.find({ _id: { $in: ids }, tenantId, active: true, $or: [{ branchIds: { $size: 0 } }, { branchIds: branchId }] }).lean(),
            Branch.findOne({ _id: branchId, tenantId }).select("languages timezone duplicateCheck").lean(),
            MenuCategory.find({ tenantId, active: true }).select("_id").lean(),
            setIds.length ? MenuSet.find({ ...branchSetsFilter(tenantId, branchId), _id: { $in: setIds } }).lean() : [],
        ])
        // Un menú fuera de sus días u horario no se puede pedir
        const setsById = new Map(sets.filter((st) => setAvailableNow(st, branch?.timezone)).map((st) => [String(st._id), st]))
        const cats = new Set(activeCats.map((c) => String(c._id)))
        const itemsById = new Map(items.filter((i) => cats.has(String(i.categoryId)))
            .map((i) => [String(i._id), { ...i, soldOutHere: (i.soldOutIn || []).some((b) => String(b) === String(branchId)) }]))
        const cartaPriced = cartaInput.length ? priceLines(cartaInput, itemsById, branch?.languages || [], setsById) : { lines: [], total: 0 }
        if (cartaPriced.error) return res.status(409).json({ code: cartaPriced.error, ...(cartaPriced.itemName ? { itemName: cartaPriced.itemName } : {}) })
        const priced = { lines: [...cartaPriced.lines, ...resPriced.lines], total: cartaPriced.total + resPriced.total }
        if (priced.lines.length > ORDER_LIMITS.lines) return bad(res)

        // ¿Ya se le mandó lo mismo a esta mesa hace poco? Con la config del local (0 = apagado)
        const windowMin = branch?.duplicateCheck?.windowMin ?? DUP_DEFAULT_MIN
        const skipCats = new Set((branch?.duplicateCheck?.skipCategoryIds || []).map(String))
        const resLines = new Set(resPriced.lines) // extras del menú especial de la reserva: no se comparan
        const skip = (l) => resLines.has(l) || (l.kind === "item" && skipCats.has(String(itemsById.get(String(l.itemId))?.categoryId ?? "")))
        const dupArgs = { tenantId, sessionId: session._id, lines: priced.lines, windowMin, skip }
        let repeats = windowMin > 0 ? await findRepeats(dupArgs) : []
        // Sin internet tampoco se pregunta: se manda y queda como posible pedido doble para el encargado
        if (repeats.length && !confirmDuplicate && !req.offline) return res.status(409).json({ code: "DUPLICATE_SUSPECT", windowMin, repeats })

        // A qué comandera va cada estación (todavía no se imprime: queda guardado para la impresión)
        const printCtx = await loadPrintCtx(tenantId, branchId)
        const targets = printTargetsFor(priced.lines, session.floorKey, printCtx, printOverrides)

        let order
        try {
            order = await Order.create({
                tenantId, branchId, sessionId: session._id, tableKey: req.params.tableKey, clientOpId,
                lines: priced.lines, totalCents: priced.total, sentBy: actor.who, deviceId: req.device._id,
                printTargets: targets.map(({ station, printerId, printerName, how }) => ({ station, printerId, printerName, how })),
                duplicateConfirmed: repeats.length > 0 && !!confirmDuplicate,
                offlineAt: req.offline?.at ?? null,
            })
        } catch (error) {
            if (error?.code === 11000) {
                const dup = await Order.findOne({ tenantId, clientOpId }).lean()
                return dup ? res.status(200).json({ order: orderOut(dup), duplicate: true }) : res.status(409).json({ code: "DUPLICATE_OPERATION" })
            }
            throw error
        }
        // Suma a la cuenta solo si sigue abierta y nadie mandó otra comanda en el medio
        // (orderRev). Si otra entró, se vuelve a chequear contra ella: así dos camareros
        // enviando lo mismo a la vez no pasan los dos el aviso de repetido.
        // Con algo nuevo, el recibo impreso ya no sirve: la mesa sale de "esperando cobro".
        let rev = session.orderRev || 0
        let updated = null
        for (let attempt = 0; attempt < 4 && !updated; attempt++) {
            updated = await TableSession.findOneAndUpdate(
                { _id: session._id, status: "open", orderRev: rev || { $in: [0, null] } },
                { $inc: { totalCents: priced.total, orderRev: 1 }, $set: { billRequest: null } },
                { returnDocument: "after" }
            ).lean()
            if (updated) break
            const cur = await TableSession.findOne({ _id: session._id }).select("status orderRev").lean()
            if (!cur || cur.status !== "open") {
                await Order.deleteOne({ _id: order._id })
                return res.status(409).json({ code: "TABLE_NOT_OPEN" })
            }
            if (windowMin > 0 && !confirmDuplicate && !req.offline) {
                repeats = await findRepeats({ ...dupArgs, excludeOrderId: order._id })
                if (repeats.length) {
                    await Order.deleteOne({ _id: order._id })
                    return res.status(409).json({ code: "DUPLICATE_SUSPECT", windowMin, repeats })
                }
            }
            rev = cur.orderRev || 0
        }
        if (!updated) {
            await Order.deleteOne({ _id: order._id })
            return res.status(409).json({ code: "ORDER_BUSY" })
        }
        if (req.offline && repeats.length) {
            await recordConflict(req, {
                kind: "duplicate_offline", clientOpId, tableKey: req.params.tableKey, tableLabel: session.tableLabel,
                summary: `Posible pedido doble en la mesa ${session.tableLabel}: ${repeats.map((x) => `${x.qty}× ${x.name}`).join(", ")} ya se había pedido ${repeats[0].minutesAgo < 1 ? "hacía menos de un minuto" : `${repeats[0].minutesAgo} min antes`}${repeats[0].by ? ` (${repeats[0].by})` : ""}. Se cargó sin internet: confirmá con la mesa y anulá si sobra.`,
                lines: repeats.map((x) => ({ name: x.name, qty: x.qty })), by: actor.who,
            })
        }
        if (lateAfterReceipt) {
            await recordConflict(req, {
                kind: "after_receipt", clientOpId, tableKey: req.params.tableKey, tableLabel: session.tableLabel,
                summary: `En la mesa ${session.tableLabel} se sumó una comanda sin internet después de imprimir el recibo. Hay que imprimir el recibo de nuevo antes de cobrar.`,
                lines: priced.lines.filter((l) => !l.setRef).map((l) => ({ name: l.name, qty: l.qty })), by: actor.who,
            })
        }
        if (order.duplicateConfirmed) console.info(`Comanda repetida confirmada · mesa ${req.params.tableKey} · ${repeats.map((x) => x.name).join(", ")} · por ${actor.who?.name ?? "?"}`)
        return res.status(201).json({ order: orderOut(order), session: sessionOut(updated), print: { ready: false, targets } })
    } catch (error) {
        return fail(res, "Device send order", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Anular una línea ya enviada (toda o algunas unidades) — clave + motivo
// ═════════════════════════════════════════════════════════════════════════════
// El motivo es una opción de una lista cerrada (sirve para las métricas);
// con "otro" hace falta escribir el detalle.
const voidSchema = z.strictObject({
    reasonCode: z.enum(Object.keys(VOID_REASONS)),
    note: cleanText(120).optional(),
    qty: z.number().int().min(1).max(ORDER_LIMITS.qty).optional(), // sin qty = todo lo que queda
    // Sin internet el servidor no puede verificar la clave en el momento: va sin clave y queda para revisar
    pin: pinSchema.optional(),
    clientOpId: z.string().regex(UUID).optional(), // reenvío de la misma anulación: no se aplica dos veces
}).refine((v) => v.reasonCode !== "otro" || (v.note && v.note.length >= 3), "Detalle")

const activeQty = (l) => (l.voided ? 0 : l.qty - (l.voidedQty || 0))

tableRouter.post("/device/tables/:tableKey/orders/:orderId/lines/:lineId/void", ...guards, validTable, validIds("orderId", "lineId"), async (req, res) => {
    const parsed = voidSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    const { reasonCode, note, pin, clientOpId: voidOp } = parsed.data
    try {
        // Con internet la clave es obligatoria. Sin internet (operación que sube después) se acepta sin clave
        if (!pin && !req.offline) return bad(res)
        if (pin) {
            const check = await checkEmployeePin(req.staff.id, req.device.tenantId, pin)
            if (!check.ok) return res.status(check.status).json(check.body)
        }
        // La misma anulación que vuelve a llegar (se cortó la conexión antes de la respuesta)
        if (voidOp) {
            const done = await Order.findOne({ _id: req.params.orderId, ...scope(req), "lines.voids.clientOpId": voidOp }).select("_id").lean()
            if (done) {
                const s = await openSession(req).lean()
                return res.status(200).json({ session: s ? sessionOut(s) : null, duplicate: true })
            }
        }

        const session = await openSession(req).select("_id totalCents paidCents pendingCents discount").lean()
        if (!session) return res.status(409).json({ code: "TABLE_NOT_OPEN" })
        // Con un QR esperando pago la cuenta no baja (entre cobrado y pendiente no se puede pasar del total)
        if (session.pendingCents) return res.status(409).json({ code: "PAYMENT_PENDING" })
        // Con un descuento del club aplicado la cuenta no baja: se calculó sobre este total
        // (y un cupón de producto paga justamente una línea). Primero se quita el descuento.
        if (session.discount) return res.status(409).json({ code: "DISCOUNT_APPLIED" })
        const order = await Order.findOne({ _id: req.params.orderId, ...scope(req), sessionId: session._id }).lean()
        const line = order?.lines.find((l) => String(l._id) === req.params.lineId)
        if (!line) return res.status(404).json({ code: "NOT_FOUND" })
        const remaining = activeQty(line)
        if (remaining <= 0) return res.status(409).json({ code: "ALREADY_VOIDED" })
        // Menú especial de una reserva: solo lo quitan Caja o el dueño (el camarero solo suma)
        if (line.resRef && !PRICE_ROLES.includes(req.staff.role)) return res.status(403).json({ code: "SPECIAL_NEEDS_DESK" })

        const entry = {
            reasonCode, reason: note ? `${VOID_REASONS[reasonCode]}: ${note}` : VOID_REASONS[reasonCode],
            at: req.offline?.at ?? new Date(), by: who(req),
            offline: !pin, clientOpId: voidOp ?? null,
        }

        let amount, marked, undo
        if (line.kind === "set" && !line.resRef) {
            // El menú entero: el menú y sus platos (van en la misma comanda)
            const targets = order.lines.filter((l) => activeQty(l) > 0 && l.setRef?.instanceKey === line.setRef?.instanceKey)
            amount = targets.reduce((n, l) => n + l.unitCents * activeQty(l), 0)
            if (session.totalCents - amount < session.paidCents) return res.status(409).json({ code: "VOID_BELOW_PAID" })
            const ids = targets.map((l) => l._id)
            marked = await Order.findOneAndUpdate(
                { _id: order._id, lines: { $elemMatch: { _id: line._id, voided: null } } },
                { $set: { "lines.$[t].voided": { ...entry, qty: 1 } }, $inc: { totalCents: -amount } },
                { returnDocument: "after", arrayFilters: [{ "t._id": { $in: ids }, "t.voided": null }] }
            ).lean()
            undo = () => Order.updateOne({ _id: order._id }, { $set: { "lines.$[t].voided": null }, $inc: { totalCents: amount } }, { arrayFilters: [{ "t._id": { $in: ids } }] })
        } else {
            // Un plato: todas o algunas unidades
            const n = parsed.data.qty ?? remaining
            if (n > remaining) return res.status(400).json({ code: "INVALID_QTY", remaining })
            amount = line.unitCents * n
            if (session.totalCents - amount < session.paidCents) return res.status(409).json({ code: "VOID_BELOW_PAID" })
            const full = n === remaining
            const current = line.voidedQty || 0
            // Atómico: solo si nadie anuló unidades de esta línea en el medio
            marked = await Order.findOneAndUpdate(
                { _id: order._id, lines: { $elemMatch: { _id: line._id, voided: null, voidedQty: current === 0 ? { $in: [0, null] } : current } } },
                {
                    $inc: { "lines.$.voidedQty": n, totalCents: -amount },
                    $push: { "lines.$.voids": { ...entry, qty: n } },
                    ...(full ? { $set: { "lines.$.voided": { ...entry, qty: n } } } : {}),
                },
                { returnDocument: "after" }
            ).lean()
            undo = () => Order.updateOne(
                { _id: order._id, "lines._id": line._id },
                { $inc: { "lines.$.voidedQty": -n, totalCents: amount }, $pop: { "lines.$.voids": 1 }, ...(full ? { $set: { "lines.$.voided": null } } : {}) }
            )
        }
        if (!marked) return res.status(409).json({ code: "TABLE_CHANGED" })

        // La cuenta solo baja si lo cobrado no cambió en el medio
        const updated = await TableSession.findOneAndUpdate(
            { _id: session._id, status: "open", pendingCents: pendingIs(0), discount: null, paidCents: { $lte: session.totalCents - amount } },
            { $inc: { totalCents: -amount } },
            { returnDocument: "after" }
        ).lean()
        if (!updated) {
            await undo()
            return res.status(409).json({ code: "TABLE_CHANGED" })
        }
        console.info(`Anulación${entry.offline ? " sin internet" : ""} · mesa ${req.params.tableKey} · ${line.name} · ${entry.reason} · por ${req.staff.name}`)
        if (entry.offline) {
            const prepared = line.kitchen?.status === "listo"
            await recordConflict(req, {
                kind: "void_offline", clientOpId: voidOp ?? null, tableKey: req.params.tableKey, tableLabel: updated.tableLabel,
                summary: `${req.staff.name} anuló sin internet ${line.kind === "set" ? "un menú" : `${parsed.data.qty ?? remaining} de ${line.name}`} en la mesa ${updated.tableLabel} (${entry.reason})${prepared ? ". Cocina ya lo había marcado como listo: va a merma" : ""}. Sin clave verificada: revisalo.`,
                lines: [{ name: line.name, qty: line.kind === "set" ? 1 : (parsed.data.qty ?? remaining) }], by: who(req),
            })
        }
        return res.status(200).json({ session: sessionOut(updated) })
    } catch (error) {
        return fail(res, "Device void line", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Cobrar (parcial o total) — clave del empleado
// ═════════════════════════════════════════════════════════════════════════════
// Efectivo, datáfono propio del local ("card") u otro. El QR de Stripe va por stripeRouter
// (lo confirma Stripe, no el equipo): acá no se acepta "qr".
const MANUAL_METHODS = PAYMENT_METHODS.filter((m) => m !== "qr")
const paySchema = z.strictObject({
    clientOpId: z.string().regex(UUID),
    method: z.enum(MANUAL_METHODS),
    reference: z.string().trim().max(40).regex(/^[\p{L}\p{N} ._/#-]*$/u).optional().default(""), // nº de operación del datáfono
    amountCents: z.number().int().min(1).max(99_999_999),
    tipCents: z.number().int().min(0).max(MAX_TIP_CENTS).default(0),
    // true = "Cobrar y liberar mesa": si con este cobro queda todo pago, se cierra en el mismo paso
    release: z.boolean().default(false),
    pin: pinSchema,
})

tableRouter.post("/device/tables/:tableKey/pay", ...guards, validTable, async (req, res) => {
    const parsed = paySchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    const { clientOpId, method, reference, amountCents, tipCents, release, pin } = parsed.data
    try {
        const session = await openSession(req).select("_id tableKey tableLabel totalCents paidCents pendingCents payments.clientOpId").lean()
        if (!session) return res.status(409).json({ code: "TABLE_NOT_OPEN" })
        if ((session.payments || []).some((p) => p.clientOpId === clientOpId)) {
            const s = await TableSession.findById(session._id).lean()
            return res.status(200).json({ session: sessionOut(s), duplicate: true })
        }
        const check = await checkEmployeePin(req.staff.id, req.device.tenantId, pin)
        if (!check.ok) return res.status(check.status).json(check.body)

        const pending = session.pendingCents || 0
        const due = Math.max(0, session.totalCents - session.paidCents - pending)
        if (amountCents > due) return res.status(409).json({ code: "AMOUNT_EXCEEDS_DUE", dueCents: due })
        // Liberar solo si este cobro completa la cuenta (si no, no se cobra nada)
        if (release && session.paidCents + amountCents < session.totalCents) {
            return res.status(409).json({ code: "NOT_FULLY_PAID", dueCents: session.totalCents - session.paidCents })
        }
        // 1) Registro permanente del cobro (antes de tocar la mesa: si algo falla, queda constancia)
        let payment
        try {
            payment = await Payment.create({
                ...scope(req), sessionId: session._id, tableKey: session.tableKey, tableLabel: session.tableLabel,
                method, provider: "manual", status: "pending", currency: serverCurrency(), amountCents, tipCents, reference,
                clientOpId, createdBy: who(req), deviceId: req.device._id,
                events: [{ type: "created", at: new Date(), note: `registrado por ${req.staff.name}` }],
            })
        } catch (error) {
            if (error?.code === 11000) return res.status(409).json({ code: "DUPLICATE_OPERATION" })
            throw error
        }
        // 2) Atómico: el total y lo pendiente no cambiaron, lo cobrado no se pasa y el mismo cobro no entra dos veces
        const entryId = new mongoose.Types.ObjectId()
        const updated = await TableSession.findOneAndUpdate(
            {
                _id: session._id, status: "open", totalCents: session.totalCents, pendingCents: pendingIs(pending),
                paidCents: { $lte: session.totalCents - pending - amountCents }, "payments.clientOpId": { $ne: clientOpId },
            },
            {
                $push: { payments: { _id: entryId, method, amountCents, tipCents, at: new Date(), by: who(req), clientOpId, paymentId: payment._id, reference, refundedCents: 0 } },
                $inc: { paidCents: amountCents, tipCents },
            },
            { returnDocument: "after" }
        ).lean()
        if (!updated) {
            await Payment.updateOne({ _id: payment._id, status: "pending" }, { $set: { status: "failed" } })
            await addEvent(payment._id, "failed", "la mesa cambió en el medio: no se cobró")
            return res.status(409).json({ code: "TABLE_CHANGED" })
        }
        // 3) Cobrado
        await Payment.updateOne({ _id: payment._id }, { $set: { status: "succeeded", paidAt: new Date(), applied: true, sessionPaymentId: entryId } })
        if (release && updated.totalCents > 0 && updated.paidCents >= updated.totalCents) {
            const done = await finalizeSession(req, updated)
            // El cobro ya quedó guardado; si el cierre choca con otro cambio, la mesa sigue abierta
            if (done.status !== 200) return res.status(201).json({ session: sessionOut(updated), released: false, code: done.body.code })
            return res.status(201).json({ session: sessionOut(updated), released: true, saleId: done.body.saleId, club: done.body.club ?? null })
        }
        return res.status(201).json({ session: sessionOut(updated), released: false })
    } catch (error) {
        return fail(res, "Device pay", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Cerrar mesa (todo cobrado) — clave del empleado
// ═════════════════════════════════════════════════════════════════════════════
// Cierra una cuenta ya cobrada: primero guarda la venta (permanente, para
// métricas) y recién después cierra la cuenta; comandas y cuenta vencen a los
// 30 días. La usan "Cerrar mesa" y "Cobrar y liberar mesa".
async function finalizeSession(req, session) {
    // Resumen por plato (sin lo anulado) para las métricas
    const orders = await Order.find({ ...scope(req), sessionId: session._id }).lean()
    const byItem = new Map()
    let voided = 0
    const staff = new Set([String(session.openedBy.id), req.staff.id])
    for (const o of orders) {
        if (o.sentBy?.id) staff.add(String(o.sentBy.id))
        for (const l of o.lines) {
            const vq = l.voided ? l.qty : (l.voidedQty || 0)
            voided += l.unitCents * vq
            const qty = l.qty - vq
            if (qty <= 0) continue
            const kind = l.kind || "item"
            const k = `${kind}|${l.itemId}|${l.name}`
            const cur = byItem.get(k) || { kind, itemId: l.itemId, name: l.name, qty: 0, totalCents: 0 }
            cur.qty += qty
            cur.totalCents += l.unitCents * qty
            byItem.set(k, cur)
        }
    }
    for (const p of session.payments || []) staff.add(String(p.by.id))
    const closedAt = new Date()

    // 1) La venta primero (permanente). 2) Recién después se cierra la cuenta.
    let sale
    try {
        sale = await Sale.create({
            ...scope(req), sessionId: session._id, channel: "sala", tableLabel: session.tableLabel, guests: session.guests,
            currency: serverCurrency(), openedAt: session.openedAt, closedAt,
            totalCents: session.totalCents, paidCents: session.paidCents, tipCents: session.tipCents, voidedCents: voided,
            discountCents: session.discount?.amountCents || 0,
            discount: session.discount ? { kind: session.discount.kind, couponId: session.discount.couponId || undefined, points: session.discount.points || 0, label: session.discount.label } : null,
            payments: (session.payments || []).map((p) => ({ method: p.method, amountCents: p.amountCents, tipCents: p.tipCents, at: p.at, byId: p.by.id, paymentId: p.paymentId || undefined })),
            items: [...byItem.values()], staffIds: [...staff], closedBy: req.staff.id,
            openedBy: session.openedBy?.id ? { id: session.openedBy.id, name: session.openedBy.name } : null,
        })
    } catch (error) {
        if (error?.code === 11000) return { status: 409, body: { code: "TABLE_CHANGED" } }
        throw error
    }
    const expireAt = keepUntil()
    const closed = await TableSession.findOneAndUpdate(
        { _id: session._id, status: "open", totalCents: session.totalCents, paidCents: session.paidCents },
        { $set: { status: "closed", closedAt, closedBy: who(req), saleId: sale._id, expireAt } },
        { returnDocument: "after" }
    ).lean()
    if (!closed) {
        await Sale.deleteOne({ _id: sale._id }) // alguien cobró o agregó algo en el medio
        return { status: 409, body: { code: "TABLE_CHANGED" } }
    }
    await Order.updateMany({ sessionId: session._id }, { $set: { expireAt } })
    // Los cobros quedan atados a su venta (las devoluciones posteriores van a la venta)
    await Payment.updateMany({ sessionId: session._id, tenantId: session.tenantId }, { $set: { saleId: sale._id } })
    // Club: canjea el cupón y suma sello y puntos con lo cobrado. Si falla, la mesa ya
    // está cerrada igual (el proceso programado concilia los cupones que queden colgados).
    let club = null
    if (closed.club || closed.discount) {
        try {
            await loyaltyHooks().onSessionClosed(closed, sale._id)
            const after = await Sale.findById(sale._id).select("club").lean()
            if (after?.club) club = { stamp: !!after.club.stampCounted, points: after.club.pointsEarned || 0 }
        } catch (error) {
            console.error("Club · cierre de mesa 🔴", error?.message)
        }
    }
    return { status: 200, body: { ok: true, saleId: String(sale._id), club } }
}

const closeSchema = z.strictObject({ pin: pinSchema })

tableRouter.post("/device/tables/:tableKey/close", ...guards, validTable, async (req, res) => {
    const parsed = closeSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const session = await openSession(req).lean()
        if (!session) return res.status(409).json({ code: "TABLE_NOT_OPEN" })
        // Con un cupón que cubre todo (un café de regalo) el total queda en 0 y se cierra igual
        if (session.totalCents <= 0 && !session.discount) return res.status(409).json({ code: "NOTHING_TO_CLOSE" })
        if (session.paidCents < session.totalCents) return res.status(409).json({ code: "NOT_FULLY_PAID", dueCents: session.totalCents - session.paidCents })
        const check = await checkEmployeePin(req.staff.id, req.device.tenantId, parsed.data.pin)
        if (!check.ok) return res.status(check.status).json(check.body)

        const done = await finalizeSession(req, session)
        return res.status(done.status).json(done.body)
    } catch (error) {
        return fail(res, "Device close table", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Marchar (lo que estaba en espera) y marcar lo que ya salió a la mesa
// ═════════════════════════════════════════════════════════════════════════════
// Sin clave: no tocan plata. Solo líneas de la cuenta abierta de ESTA mesa.
const lineIdsSchema = z.array(z.string().regex(OBJECT_ID)).min(1).max(ORDER_LIMITS.lines)
const fireSchema = z.strictObject({ lineIds: lineIdsSchema })
const servedSchema = z.strictObject({ lineIds: lineIdsSchema, served: z.boolean() })

// Aplica un cambio a las líneas pedidas, comanda por comanda, con arrayFilters
// (atómico por línea: dos camareros marcando a la vez no se pisan)
async function updateLines(req, ids, filter, set) {
    const session = await openSession(req).select("_id").lean()
    if (!session) return { error: "TABLE_NOT_OPEN" }
    const wanted = [...new Set(ids)]
    const orders = await Order.find({ ...scope(req), sessionId: session._id, "lines._id": { $in: wanted } }).select("_id lines._id").lean()
    const found = orders.flatMap((o) => o.lines.map((l) => String(l._id))).filter((id) => wanted.includes(id))
    if (found.length !== wanted.length) return { error: "NOT_FOUND" }
    // ObjectId explícitos: dentro de arrayFilters no siempre se convierten solos
    const oids = wanted.map((id) => new mongoose.Types.ObjectId(id))
    let changed = 0
    for (const o of orders) {
        const r = await Order.updateOne({ _id: o._id }, { $set: set }, { arrayFilters: [{ "l._id": { $in: oids }, ...filter }] })
        changed += r.modifiedCount ?? r.matchedCount ?? 0
    }
    return { changed }
}

tableRouter.post("/device/tables/:tableKey/lines/fire", ...guards, validTable, async (req, res) => {
    const parsed = fireSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const r = await updateLines(req, parsed.data.lineIds, { "l.held": true, "l.voided": null }, { "lines.$[l].held": false, "lines.$[l].firedAt": new Date() })
        if (!r.error && !r.changed) return res.status(409).json({ code: "NOTHING_CHANGED" })
        if (r.error) return res.status(r.error === "NOT_FOUND" ? 404 : 409).json({ code: r.error })
        // TODO (tanda 2): mandar a la impresora de la estación lo que se acaba de marchar
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Device fire lines", error)
    }
})

tableRouter.post("/device/tables/:tableKey/lines/served", ...guards, validTable, async (req, res) => {
    const parsed = servedSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        // Se marca solo lo que ya está en marcha (no en espera), no anulado y no el renglón del menú.
        // $ne en vez de igualdad: las comandas guardadas antes de existir estos campos no los tienen.
        const filter = { "l.kind": { $ne: "set" }, "l.held": { $ne: true }, "l.voided": null }
        const value = parsed.data.served ? { at: new Date(), by: who(req) } : null
        const r = await updateLines(req, parsed.data.lineIds, filter, { "lines.$[l].served": value })
        if (r.error) return res.status(r.error === "NOT_FOUND" ? 404 : 409).json({ code: r.error })
        if (!r.changed) return res.status(409).json({ code: "NOTHING_CHANGED" })
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Device served lines", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Reimprimir una comanda ya enviada (se perdió o se manchó el papel)
// ═════════════════════════════════════════════════════════════════════════════
// El camarero o la caja eligen qué reimprimir: lo de cocina, lo de barra/salón
// (bebidas) o las dos. El ticket lo arma el SERVIDOR desde la comanda guardada:
// solo lo que sigue vigente (sin lo anulado ni lo movido), marcado como
// REIMPRESIÓN para que cocina no lo prepare dos veces. Queda registrado quién
// lo pidió. Sin clave: no mueve plata. Tope de 20 por comanda y una cada 5 s.
// TODO (tanda 2): crear el trabajo de impresión para la comandera de cada
// estación (o la "general" si el local tiene una sola). Hoy solo se registra.
const REPRINT_TARGETS = { cocina: ["cocina"], barra: ["barra"], ambas: ["cocina", "barra"] }
const REPRINT_COOLDOWN_MS = 5_000
const reprintSchema = z.strictObject({ target: z.enum(Object.keys(REPRINT_TARGETS)), clientOpId: z.string().regex(UUID) })
const stationOf = (l) => (l.station === "barra" ? "barra" : "cocina")
function reprintTickets(order, stations) {
    const out = []
    for (const station of stations) {
        const lines = order.lines
            .filter((l) => l.kind !== "set" && stationOf(l) === station && activeQty(l) > 0)
            .map((l) => ({
                name: l.name, qty: activeQty(l), note: l.note || "", course: l.course || "",
                options: (l.options || []).map((op) => op.name).filter(Boolean),
                setStep: l.setRef?.stepName ?? null, held: !!l.held,
            }))
        if (lines.length) out.push({ station, lines })
    }
    return out
}

tableRouter.post("/device/tables/:tableKey/orders/:orderId/reprint", ...guards, validTable, validIds("orderId"), async (req, res) => {
    const parsed = reprintSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    const { target, clientOpId } = parsed.data
    try {
        const session = await openSession(req).select("_id tableLabel floorKey").lean()
        if (!session) return res.status(409).json({ code: "TABLE_NOT_OPEN" })
        // La comanda tiene que ser de la cuenta abierta de ESTA mesa y de este local
        const order = await Order.findOne({ _id: req.params.orderId, ...scope(req), sessionId: session._id }).lean()
        if (!order) return res.status(404).json({ code: "NOT_FOUND" })
        if ((order.reprints || []).some((r) => r.clientOpId === clientOpId)) return res.status(200).json({ duplicate: true, printer: { ready: false } })

        const found = reprintTickets(order, REPRINT_TARGETS[target])
        if (!found.length) return res.status(409).json({ code: "NOTHING_TO_PRINT" })
        // Misma comandera que el envío original; si ya no existe, la que corresponda hoy
        const printCtx = await loadPrintCtx(scope(req).tenantId, scope(req).branchId)
        const tickets = found.map((t) => {
            const orig = (order.printTargets || []).find((x) => x.station === t.station)
            const r = resolvePrinter(printCtx, session.floorKey, t.station, orig?.printerId ? String(orig.printerId) : null)
            return { ...t, printerName: r?.printer.name ?? null }
        })

        // Atómico: sin repetir la operación, con tope por comanda y una cada 5 s
        const now = new Date()
        const updated = await Order.findOneAndUpdate(
            {
                _id: order._id, ...scope(req), sessionId: session._id,
                "reprints.clientOpId": { $ne: clientOpId },
                [`reprints.${ORDER_LIMITS.reprints - 1}`]: { $exists: false },
                $or: [{ lastReprintAt: null }, { lastReprintAt: { $lt: new Date(now.getTime() - REPRINT_COOLDOWN_MS) } }],
            },
            {
                $push: { reprints: { stations: tickets.map((t) => t.station), at: now, by: who(req), deviceId: req.device._id, clientOpId } },
                $set: { lastReprintAt: now },
            },
            { returnDocument: "after" }
        ).select("reprints").lean()
        if (!updated) {
            const cur = await Order.findById(order._id).select("reprints lastReprintAt").lean()
            if ((cur?.reprints || []).some((r) => r.clientOpId === clientOpId)) return res.status(200).json({ duplicate: true, printer: { ready: false } })
            if ((cur?.reprints || []).length >= ORDER_LIMITS.reprints) return res.status(409).json({ code: "REPRINT_LIMIT" })
            return res.status(429).json({ code: "REPRINT_TOO_SOON" })
        }
        console.info(`Reimpresión · mesa ${session.tableLabel} · comanda ${order._id} · ${tickets.map((t) => t.station).join("+")} · por ${req.staff.name}`)
        return res.status(201).json({
            reprint: { stations: tickets.map((t) => t.station), at: now, by: req.staff.name, count: updated.reprints.length },
            ticket: { tableLabel: session.tableLabel, sentAt: order.createdAt, sentBy: order.sentBy?.name ?? "", tickets },
            // Todavía no hay comandera activa: el equipo avisa que quedó registrada
            printer: { ready: false },
        })
    } catch (error) {
        return fail(res, "Device reprint order", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Recibo (precuenta) para llevar a la mesa antes de cobrar
// ═════════════════════════════════════════════════════════════════════════════
// El detalle lo arma el servidor desde las comandas guardadas (el equipo solo
// lo imprime): lo anulado y lo movido no aparece; los cambios de precio, sí.
// Imprimirlo deja la mesa "esperando cobro" y cuenta las reimpresiones.
// No es una factura: el texto lo dice. Sin clave: no mueve plata.
function receiptLines(orders) {
    const out = []
    const sets = new Map() // instanceKey → línea del menú (sus platos van adentro)
    for (const o of orders) {
        for (const l of o.lines) {
            const qty = activeQty(l)
            if (qty <= 0) continue
            const changed = (l.priceChanges || []).length > 0
            const row = {
                name: l.name, qty, unitCents: l.unitCents, totalCents: l.unitCents * qty,
                options: (l.options || []).map((op) => op.name), note: l.note || "",
                priceNote: changed ? l.priceChanges[l.priceChanges.length - 1].reason : "",
                fromCents: changed ? l.priceChanges[0].fromCents : null,
                items: [],
            }
            if (l.kind === "set") { sets.set(l.setRef?.instanceKey, row); out.push(row); continue }
            const parent = l.setRef ? sets.get(l.setRef.instanceKey) : null
            if (parent) parent.items.push({ name: l.name, step: l.setRef.stepName || "", options: row.options, extraCents: l.unitCents })
            else out.push(row)
        }
    }
    // Platos sueltos iguales (mismo precio, opciones y nota) en una sola fila
    const merged = []
    for (const r of out) {
        const same = !r.items.length && merged.find((m) => !m.items.length && m.name === r.name && m.unitCents === r.unitCents && m.note === r.note
            && m.priceNote === r.priceNote && m.options.join("|") === r.options.join("|"))
        if (same) { same.qty += r.qty; same.totalCents += r.totalCents } else merged.push({ ...r })
    }
    return merged
}

// Arma el recibo desde lo guardado (lo usan imprimir y ver)
async function buildReceipt(req, session, printedAt) {
    const { tenantId, branchId } = scope(req)
    const [orders, tenant, branch] = await Promise.all([
        Order.find({ ...scope(req), sessionId: session._id }).sort({ createdAt: 1 }).limit(200).lean(),
        Tenant.findById(tenantId).select("name legalName").lean(),
        Branch.findOne({ _id: branchId, tenantId }).select("name address timezone").lean(),
    ])
    return {
        restaurant: tenant?.name ?? "", legalName: tenant?.legalName ?? "",
        branch: branch?.name ?? "", address: branch?.address ? [branch.address.street, [branch.address.postalCode, branch.address.city].filter(Boolean).join(" ")].filter(Boolean).join(" · ") : "",
        timezone: branch?.timezone || "UTC", currency: serverCurrency(),
        table: session.tableLabel, guests: session.guests, openedAt: session.openedAt,
        printedAt, printedBy: req.staff.name, printCount: session.billRequest?.printCount || 0,
        copy: (session.billRequest?.printCount || 0) > 1,
        lines: receiptLines(orders),
        // Descuento del club (uno solo): subtotal − descuento = total
        subtotalCents: session.totalCents + (session.discount?.amountCents || 0),
        discount: session.discount ? { label: session.discount.label, amountCents: session.discount.amountCents } : null,
        clubName: session.club?.name || "",
        totalCents: session.totalCents, paidCents: session.paidCents, dueCents: Math.max(0, session.totalCents - session.paidCents),
        payments: (session.payments || []).map((p) => ({ method: p.method, amountCents: p.amountCents })),
    }
}

// Ver el recibo sin imprimir (no cambia el estado ni cuenta impresiones)
tableRouter.get("/device/tables/:tableKey/receipt", ...guards, validTable, async (req, res) => {
    try {
        const session = await openSession(req).lean()
        if (!session) return res.status(409).json({ code: "TABLE_NOT_OPEN" })
        if (session.totalCents <= 0 && !session.discount) return res.status(409).json({ code: "NOTHING_TO_PRINT" })
        return res.status(200).json({ receipt: await buildReceipt(req, session, session.billRequest?.printedAt ?? new Date()), session: sessionOut(session) })
    } catch (error) {
        return fail(res, "Device receipt view", error)
    }
})

// Imprimir el recibo: deja la mesa "esperando cobro" y cuenta la impresión.
// TODO (tanda 2): mandar el ticket a la impresora de caja; hoy el equipo lo muestra en pantalla.
tableRouter.post("/device/tables/:tableKey/receipt", ...guards, validTable, async (req, res) => {
    try {
        const now = new Date()
        // Atómico: marca "esperando cobro" (conserva el método si ya lo dijeron) y suma una impresión.
        // Dos casos: no había pedido de cuenta (se crea) o ya había (solo suma la impresión).
        const base = { ...scope(req), tableKey: req.params.tableKey, status: "open", $or: [{ totalCents: { $gt: 0 } }, { discount: { $ne: null } }] }
        const session = await TableSession.findOneAndUpdate({ ...base, billRequest: null },
            { $set: { billRequest: { method: null, at: now, by: who(req), printedAt: now, printCount: 1 } } }, { returnDocument: "after" }).lean()
            || await TableSession.findOneAndUpdate({ ...base, billRequest: { $ne: null } },
                { $set: { "billRequest.printedAt": now }, $inc: { "billRequest.printCount": 1 } }, { returnDocument: "after" }).lean()
        if (!session) {
            const open = await openSession(req).select("totalCents").lean()
            return res.status(409).json({ code: open ? "NOTHING_TO_PRINT" : "TABLE_NOT_OPEN" })
        }
        const receipt = await buildReceipt(req, session, now)
        return res.status(200).json({ receipt, session: sessionOut(session) })
    } catch (error) {
        return fail(res, "Device receipt", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Cambiar el precio de una línea — solo caja, con su clave y un motivo
// ═════════════════════════════════════════════════════════════════════════════
// Para un descuento puntual o algo que no está en la carta (un agregado o algo
// que se saca). Queda el historial en la línea (de cuánto a cuánto, por qué y
// quién). La cuenta nunca puede quedar por debajo de lo ya cobrado.
const priceSchema = z.strictObject({
    unitCents: z.number().int().min(0).max(MAX_UNIT_CENTS),
    reasonCode: z.enum(Object.keys(PRICE_REASONS)),
    note: cleanText(120).optional(),
    pin: pinSchema,
}).refine((v) => v.reasonCode !== "otro" || (v.note && v.note.length >= 3), "Detalle")

tableRouter.post("/device/tables/:tableKey/orders/:orderId/lines/:lineId/price", ...guards, validTable, validIds("orderId", "lineId"), async (req, res) => {
    // Solo la pantalla de caja, con Caja o el dueño adentro (una tablet de sala no puede, aunque mande el pedido a mano)
    if (req.device.kind !== "caja" || !PRICE_ROLES.includes(req.staff.role)) return res.status(403).json({ code: "FORBIDDEN" })
    const parsed = priceSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    const { unitCents, reasonCode, note, pin } = parsed.data
    try {
        const check = await checkEmployeePin(req.staff.id, req.device.tenantId, pin)
        if (!check.ok) return res.status(check.status).json(check.body)

        const session = await openSession(req).select("_id totalCents paidCents pendingCents discount").lean()
        if (!session) return res.status(409).json({ code: "TABLE_NOT_OPEN" })
        // Con un QR esperando pago la cuenta no baja (entre cobrado y pendiente no se puede pasar del total)
        if (session.pendingCents) return res.status(409).json({ code: "PAYMENT_PENDING" })
        // Descuento del club aplicado: los descuentos no se acumulan y se calculó sobre este total
        if (session.discount) return res.status(409).json({ code: "DISCOUNT_APPLIED" })
        const order = await Order.findOne({ _id: req.params.orderId, ...scope(req), sessionId: session._id }).lean()
        const line = order?.lines.find((l) => String(l._id) === req.params.lineId)
        if (!line) return res.status(404).json({ code: "NOT_FOUND" })
        const units = activeQty(line)
        if (units <= 0) return res.status(409).json({ code: "ALREADY_VOIDED" })
        const delta = (unitCents - line.unitCents) * units
        if (delta === 0) return res.status(409).json({ code: "NOTHING_CHANGED" })
        if (session.totalCents + delta < session.paidCents) return res.status(409).json({ code: "PRICE_BELOW_PAID" })

        const entry = {
            fromCents: line.unitCents, toCents: unitCents, reasonCode,
            reason: note ? `${PRICE_REASONS[reasonCode]}: ${note}` : PRICE_REASONS[reasonCode], at: new Date(), by: who(req),
        }
        const vq = line.voidedQty || 0
        // Atómico: solo si la línea sigue igual (mismo precio, mismas unidades)
        const marked = await Order.findOneAndUpdate(
            { _id: order._id, lines: { $elemMatch: { _id: line._id, voided: null, unitCents: line.unitCents, qty: line.qty, voidedQty: vq === 0 ? { $in: [0, null] } : vq } } },
            { $set: { "lines.$.unitCents": unitCents }, $push: { "lines.$.priceChanges": entry }, $inc: { totalCents: delta } },
            { returnDocument: "after" }
        ).lean()
        if (!marked) return res.status(409).json({ code: "TABLE_CHANGED" })
        const updated = await TableSession.findOneAndUpdate(
            { _id: session._id, status: "open", discount: null, ...(delta < 0 ? { pendingCents: pendingIs(0) } : {}), paidCents: { $lte: session.totalCents + delta } },
            { $inc: { totalCents: delta } },
            { returnDocument: "after" }
        ).lean()
        if (!updated) {
            await Order.updateOne({ _id: order._id, "lines._id": line._id }, { $set: { "lines.$.unitCents": line.unitCents }, $pop: { "lines.$.priceChanges": 1 }, $inc: { totalCents: -delta } })
            return res.status(409).json({ code: "TABLE_CHANGED" })
        }
        console.info(`Precio · mesa ${req.params.tableKey} · ${line.name} · ${line.unitCents}→${unitCents} · ${entry.reason} · por ${req.staff.name}`)
        return res.status(200).json({ session: sessionOut(updated) })
    } catch (error) {
        return fail(res, "Device line price", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Mover líneas o una comanda entera a otra mesa (se cargó donde no iba)
// ═════════════════════════════════════════════════════════════════════════════
// Con clave de quien lo hace. Si la mesa destino está libre, se abre.
// Un menú se mueve entero. No se puede mover lo que ya está cobrado (la cuenta
// de origen no puede quedar por debajo de lo abonado).
// Sin transacciones: 1) baja la cuenta de origen, 2) saca las unidades de la
// comanda, 3) crea la comanda en destino, 4) sube la cuenta destino; si un
// paso choca, se deshacen los anteriores en orden inverso.
const moveSchema = z.strictObject({
    clientOpId: z.string().regex(UUID),
    toTableKey: z.string().regex(TABLE_KEY),
    // Qué se mueve: líneas de una o varias comandas de la mesa. qty solo para platos
    // sueltos (un menú va entero). Sin lineId = la comanda completa.
    items: z.array(z.strictObject({
        orderId: z.string().regex(OBJECT_ID),
        lineId: z.string().regex(OBJECT_ID).optional(),
        qty: z.number().int().min(1).max(ORDER_LIMITS.qty).optional(),
    })).min(1).max(ORDER_LIMITS.lines),
    guests: z.number().int().min(1).max(50).default(1),
    // La mesa destino ya está abierta (con o sin consumo): hay que confirmarlo
    confirmTarget: z.boolean().default(false),
    employeeId: z.string().regex(OBJECT_ID).optional(), // desde la caja: quién lo hace
    pin: pinSchema,
})

tableRouter.post("/device/tables/:tableKey/move", ...guards, validTable, async (req, res) => {
    const parsed = moveSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    const { clientOpId, toTableKey, items, guests, confirmTarget, employeeId, pin } = parsed.data
    const fromKey = req.params.tableKey
    if (toTableKey === fromKey) return res.status(400).json({ code: "SAME_TABLE" })
    const { tenantId, branchId } = scope(req)
    try {
        const again = await Order.findOne({ tenantId, clientOpId }).lean()
        if (again) return again.movedFrom ? res.status(200).json({ duplicate: true }) : res.status(409).json({ code: "DUPLICATE_OPERATION" })

        const { map } = await planTables(req)
        const target = map.get(toTableKey)
        if (!target || !map.get(fromKey)) return res.status(404).json({ code: "NOT_FOUND" })
        const source = await openSession(req).select("_id totalCents paidCents pendingCents tableLabel discount").lean()
        if (!source) return res.status(409).json({ code: "TABLE_NOT_OPEN" })
        // Con descuento del club la cuenta de origen no baja (se calculó sobre este total)
        if (source.discount) return res.status(409).json({ code: "DISCOUNT_APPLIED" })

        // Mesa destino abierta: se confirma antes (con consumo o abierta sin nada). Antes de pedir la clave.
        let dest = await TableSession.findOne({ ...scope(req), tableKey: toTableKey, status: "open" }).select("_id totalCents").lean()
        if (dest && !confirmTarget) return res.status(409).json({ code: dest.totalCents > 0 ? "TARGET_HAS_ITEMS" : "TARGET_OPEN_EMPTY", totalCents: dest.totalCents })

        // Clave de quien mueve (desde la caja puede ser otra persona)
        const actor = employeeId && employeeId !== req.staff.id
            ? await actorFor(req, { employeeId, pin })
            : await checkEmployeePin(req.staff.id, tenantId, pin).then((c) => (c.ok ? { ok: true, who: who(req) } : c))
        if (!actor.ok) return res.status(actor.status).json(actor.body)

        // Comandas de ESTA mesa que se tocan
        const orderIds = [...new Set(items.map((i) => i.orderId))]
        const orders = await Order.find({ _id: { $in: orderIds }, ...scope(req), sessionId: source._id }).lean()
        if (orders.length !== orderIds.length) return res.status(404).json({ code: "NOT_FOUND" })

        // Qué se mueve de cada comanda: Map(orderId → Map(lineId → unidades))
        const plan = new Map(orders.map((o) => [String(o._id), { order: o, picks: new Map() }]))
        for (const it of items) {
            const { order, picks } = plan.get(it.orderId)
            const byId = new Map(order.lines.map((l) => [String(l._id), l]))
            const addInstance = (key) => order.lines.filter((l) => l.setRef?.instanceKey === key && activeQty(l) > 0).forEach((l) => picks.set(String(l._id), activeQty(l)))
            if (!it.lineId) { order.lines.filter((l) => activeQty(l) > 0).forEach((l) => picks.set(String(l._id), activeQty(l))); continue }
            const l = byId.get(it.lineId)
            if (!l) return res.status(404).json({ code: "NOT_FOUND" })
            const left = activeQty(l)
            if (left <= 0) return res.status(409).json({ code: "ALREADY_VOIDED" })
            if (l.setRef) {
                if (it.qty !== undefined) return res.status(400).json({ code: "INVALID_QTY" })
                addInstance(l.setRef.instanceKey)
            } else {
                const n = it.qty ?? left
                if (n > left) return res.status(400).json({ code: "INVALID_QTY", remaining: left })
                picks.set(it.lineId, n)
            }
        }
        const groups = [...plan.values()].filter((g) => g.picks.size).map((g) => ({
            order: g.order,
            moving: [...g.picks.entries()].map(([id, n]) => ({ line: g.order.lines.find((l) => String(l._id) === id), n })),
        }))
        const moving = groups.flatMap((g) => g.moving)
        if (!moving.length) return res.status(409).json({ code: "NOTHING_CHANGED" })
        // El menú especial queda atado a la mesa donde se sentó la reserva
        if (moving.some((m) => m.line.resRef)) return res.status(409).json({ code: "SPECIAL_NOT_MOVABLE" })
        if (moving.length > ORDER_LIMITS.lines) return res.status(400).json({ code: "VALIDATION_ERROR" })
        const amount = moving.reduce((t, m) => t + m.line.unitCents * m.n, 0)
        if (source.totalCents - amount < source.paidCents) return res.status(409).json({ code: "MOVE_BELOW_PAID" })
        if (source.pendingCents) return res.status(409).json({ code: "PAYMENT_PENDING" })

        // Cuenta destino: la abierta o una nueva (índice único: si otro la abre a la vez, se usa esa)
        let opened = false
        if (!dest) {
            try {
                dest = await TableSession.create({ ...scope(req), tableKey: toTableKey, tableLabel: target.label, floorKey: target.floorKey, guests, openedBy: actor.who, openedAt: new Date() })
                opened = true
            } catch (error) {
                if (error?.code !== 11000) throw error
                // Justo la abrió otro: hay que volver a confirmar
                return res.status(409).json({ code: "TARGET_OPEN_EMPTY", totalCents: 0 })
            }
        }
        const dropOpened = () => (opened ? TableSession.deleteOne({ _id: dest._id, status: "open", totalCents: 0, paidCents: 0 }) : null)

        // 1) Baja la cuenta de origen (solo si lo cobrado sigue entrando)
        const src = await TableSession.findOneAndUpdate(
            { _id: source._id, status: "open", pendingCents: pendingIs(0), discount: null, paidCents: { $lte: source.totalCents - amount } },
            { $inc: { totalCents: -amount } }, { returnDocument: "after" }
        ).lean()
        if (!src) { await dropOpened(); return res.status(409).json({ code: "TABLE_CHANGED" }) }
        const undo1 = () => TableSession.updateOne({ _id: source._id }, { $inc: { totalCents: amount } })

        // 2) Saca las unidades de cada comanda de origen, atómico por comanda (cada línea tiene que seguir igual).
        //    Si una comanda choca, se deshacen las anteriores.
        const at = new Date()
        const moveEntry = (n) => ({ qty: n, toTableKey, toTableLabel: target.label, at, by: actor.who })
        const undos = []
        const undoAll = async () => { for (const u of undos.reverse()) await u(); await undo1(); await dropOpened() }
        for (const g of groups) {
            const sub = g.moving.reduce((t, m) => t + m.line.unitCents * m.n, 0)
            const cond = g.moving.map(({ line }) => {
                const vq = line.voidedQty || 0
                return { lines: { $elemMatch: { _id: line._id, voided: null, qty: line.qty, unitCents: line.unitCents, voidedQty: vq === 0 ? { $in: [0, null] } : vq } } }
            })
            const inc = { totalCents: -sub }, push = {}, filters = [], undoInc = { totalCents: sub }, undoPop = {}
            g.moving.forEach(({ line, n }, i) => {
                inc[`lines.$[m${i}].qty`] = -n
                push[`lines.$[m${i}].moves`] = moveEntry(n)
                filters.push({ [`m${i}._id`]: line._id })
                undoInc[`lines.$[m${i}].qty`] = n
                undoPop[`lines.$[m${i}].moves`] = 1
            })
            const taken = await Order.findOneAndUpdate({ _id: g.order._id, $and: cond }, { $inc: inc, $push: push }, { returnDocument: "after", arrayFilters: filters }).lean()
            if (!taken) { await undoAll(); return res.status(409).json({ code: "TABLE_CHANGED" }) }
            undos.push(() => Order.updateOne({ _id: g.order._id }, { $inc: undoInc, $pop: undoPop }, { arrayFilters: filters }))
        }

        // 3) Una comanda nueva en destino con todo lo movido (mantiene en espera / servido / cambios de precio)
        let created
        try {
            created = await Order.create({
                tenantId, branchId, sessionId: dest._id, tableKey: toTableKey, clientOpId,
                totalCents: amount, sentBy: actor.who, deviceId: req.device._id,
                movedFrom: { tableKey: fromKey, tableLabel: source.tableLabel, orderId: groups[0].order._id },
                lines: moving.map(({ line, n }) => ({
                    itemId: line.itemId, name: line.name, qty: n, unitCents: line.unitCents, options: line.options, note: line.note,
                    course: line.course, station: line.station, kind: line.kind || "item", setRef: line.setRef || null,
                    held: !!line.held, firedAt: line.firedAt ?? null, served: line.served ?? null,
                    priceChanges: line.priceChanges || [], movedFrom: { tableKey: fromKey, tableLabel: source.tableLabel },
                })),
            })
        } catch (error) {
            await undoAll()
            if (error?.code === 11000) return res.status(409).json({ code: "DUPLICATE_OPERATION" })
            throw error
        }

        // 4) Sube la cuenta destino (si justo la cerraron, se deshace todo). Si tenía recibo impreso, sale de "esperando cobro".
        const dst = await TableSession.findOneAndUpdate({ _id: dest._id, status: "open" }, { $inc: { totalCents: amount }, $set: { billRequest: null } }, { returnDocument: "after" }).lean()
        if (!dst) {
            await Order.deleteOne({ _id: created._id }); await undoAll()
            return res.status(409).json({ code: "TABLE_CHANGED" })
        }
        console.info(`Mover · mesa ${fromKey} → ${toTableKey} · ${moving.length} líneas de ${groups.length} comandas · por ${actor.who.name}`)
        return res.status(201).json({ session: sessionOut(src), target: sessionOut(dst), opened })
    } catch (error) {
        return fail(res, "Device move lines", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Liberar una mesa sin consumo (se sentaron y se fueron, o se abrió por error)
// ═════════════════════════════════════════════════════════════════════════════
tableRouter.post("/device/tables/:tableKey/cancel", ...guards, validTable, async (req, res) => {
    try {
        const session = await openSession(req).select("_id totalCents paidCents discount").lean()
        if (!session) return res.status(409).json({ code: "TABLE_NOT_OPEN" })
        // Un descuento que deja el total en 0 no es "sin consumo": se cierra, no se libera
        if (session.totalCents > 0 || session.paidCents > 0 || session.discount) return res.status(409).json({ code: "TABLE_HAS_CONSUMPTION" })
        const hasOrders = await Order.countDocuments({ sessionId: session._id })
        const expireAt = keepUntil()
        const r = hasOrders
            // Todo anulado: queda registro 30 días de lo que se anuló
            ? await TableSession.updateOne({ _id: session._id, status: "open", totalCents: 0, paidCents: 0, discount: null }, { $set: { status: "cancelled", closedAt: new Date(), closedBy: who(req), expireAt } })
            : await TableSession.deleteOne({ _id: session._id, status: "open", totalCents: 0, paidCents: 0, discount: null })
        if (!(r.matchedCount || r.deletedCount)) return res.status(409).json({ code: "TABLE_CHANGED" })
        if (hasOrders) await Order.updateMany({ sessionId: session._id }, { $set: { expireAt } })
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Device cancel table", error)
    }
})

module.exports = tableRouter