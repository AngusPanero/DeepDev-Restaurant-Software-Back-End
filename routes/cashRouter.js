// ─────────────────────────────────────────────────────────────────────────────
// Arqueo de caja.
//
// Quién hace qué (todo se vuelve a validar acá; la interfaz solo muestra):
//   Dueño (/admin, su clave de firma)
//     - elige si el arqueo lo hace solo él o también Caja / Encargado y en qué
//       locales; por local, si la caja se abre contando o con un monto fijo;
//       margen de diferencia, monto de retiro con doble firma, mail de avisos
//     - elige quién ve balances desde el equipo y le pone su CLAVE DE BALANCES
//       (distinta de la de trabajo)
//     - ve balances por fecha, los descarga en PDF o CSV y hace ajustes con motivo
//   Caja / Encargado (equipo del local, su clave), si el dueño lo habilitó:
//     abre la caja, carga gastos / retiros / ingresos / propinas pagadas y la
//     cierra A CIEGAS (cuenta sin ver cuánto debería haber).
//   Quien tenga clave de balances: abre la vista de balances en el equipo por
//     10 minutos (queda registrado quién y cuándo).
//
// Lo que "tendría que haber" en efectivo lo calcula el servidor con los cobros
// reales y los movimientos, y no viaja a la pantalla antes del cierre.
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const crypto = require("crypto")
const path = require("path")
const mongoose = require("mongoose")
const { z } = require("zod")
const { rateLimit } = require("express-rate-limit")
const cashRouter = express.Router()

const Tenant = require("../models/TenantSchema")
const Branch = require("../models/BranchSchema")
const Employee = require("../models/EmployeeSchema")
const Device = require("../models/DeviceSchema")
const Payment = require("../models/PaymentSchema")
const TableSession = require("../models/TableSessionSchema")
const { DeviceConflict } = require("../models/DeviceOpSchema")
const { CashSession, CashMovement, BalanceUnlock, EXPENSE_CATEGORIES, MAX_CENTS } = require("../models/CashSchema")
const T = require("../utils/scheduleTime")
const { ownerGuards, ownerSign, validId } = require("../middleware/ownerGuard")
const { audit } = require("../middleware/requireSignature")
const { deviceAuth, requireStaff, deviceLimiter, checkEmployeePin } = require("./deviceRouter")
const { clientKey } = require("../middleware/rateLimitMiddleware")
const { objectId, badRequest, OBJECT_ID } = require("../utils/validators")
const { EMPLOYEE_PIN_REGEX, hashPin, verifyPinHash, isWeakPin } = require("../utils/signPin")
const { serverCurrency } = Tenant

const MANAGER_ROLES = ["caja", "encargado", "admin"]
const VIEWER_ROLES = ["admin", "encargado", "caja"]
const UNLOCK_MS = 10 * 60 * 1000
const MAX_BALANCE_ATTEMPTS = 5
const BALANCE_LOCK_MS = 15 * 60 * 1000
const STALE_OPEN_MS = 16 * 60 * 60 * 1000
const MAX_RANGE_DAYS = 93
const MAX_OWNER_HISTORY_DAYS = 800

// Billetes y monedas por moneda (céntimos)
const DENOMS = {
    EUR: [50000, 20000, 10000, 5000, 2000, 1000, 500, 200, 100, 50, 20, 10, 5, 2, 1],
    CHF: [100000, 20000, 10000, 5000, 2000, 1000, 500, 200, 100, 50, 20, 10, 5],
    ARS: [2000000, 1000000, 200000, 100000, 50000, 20000, 10000, 5000, 2000, 1000],
}

const oid = (v) => new mongoose.Types.ObjectId(String(v))
const bad = (res) => res.status(400).json({ code: "VALIDATION_ERROR" })
const fail = (res, where, error) => {
    console.error(`${where} 🔴`, error?.message)
    if (!res.headersSent) res.status(500).json({ code: "INTERNAL_ERROR" })
}
const send = (res, r) => res.status(r.status).json(r.body)
const noCtrl = (v) => !/[\u0000-\u001F\u007F]/.test(v)
const actorOf = (e) => ({ id: e.id ? oid(e.id) : e._id, name: e.name, role: e.role })
const money = (cents, currency) => new Intl.NumberFormat("es-ES", { style: "currency", currency }).format((cents || 0) / 100)
const unlockLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: "draft-8", legacyHeaders: false, keyGenerator: clientKey, message: { code: "TOO_MANY_REQUESTS" } })
const reportLimiter = rateLimit({ windowMs: 60 * 1000, limit: 30, standardHeaders: "draft-8", legacyHeaders: false, keyGenerator: clientKey, message: { code: "TOO_MANY_REQUESTS" } })

// Avisos por mail (nodemailer de contactRouter). Se piden al usarse: si el mail falla, la caja sigue.
const alert = (settings, payload) => {
    if (!settings.alertEmail) return
    require("./contactRouter").sendCashAlert(settings.alertEmail, payload).catch((err) => console.error("Aviso de caja 🔴", err?.code || err?.message))
}

// ═════════════════════════════════════════════════════════════════════════════
//  Configuración
// ═════════════════════════════════════════════════════════════════════════════
async function loadCash(tenantId) {
    const t = await Tenant.findOne({ _id: tenantId, status: "active" }).select("cash name").lean()
    const s = t?.cash || {}
    return {
        restaurant: t?.name || "",
        managers: s.managers === "admin_encargado" ? "admin_encargado" : "admin",
        managerBranchIds: (s.managerBranchIds || []).map(String),
        openings: (s.openings || []).map((o) => ({ branchId: String(o.branchId), mode: o.mode === "fixed" ? "fixed" : "counted", fixedCents: o.fixedCents || 0 })),
        diffAlertCents: Number.isInteger(s.diffAlertCents) ? s.diffAlertCents : 500,
        twoSigCents: Number.isInteger(s.twoSigCents) ? s.twoSigCents : 20000,
        alertEmail: s.alertEmail || null,
        balanceViewerIds: (s.balanceViewerIds || []).map(String),
        blockOpenTables: s.blockOpenTables !== false,
        updatedAt: s.updatedAt || null,
    }
}
const openingFor = (settings, branchId) => settings.openings.find((o) => o.branchId === String(branchId)) || { branchId: String(branchId), mode: "counted", fixedCents: 0 }
const settingsOut = ({ restaurant: _r, ...s }) => s

// ═════════════════════════════════════════════════════════════════════════════
//  Cuentas de un turno
// ═════════════════════════════════════════════════════════════════════════════
// De qué caja es cada cobro en efectivo:
//   - el cobrado en un equipo de caja con su turno abierto → esa caja
//   - el resto (equipos de los camareros, o una caja sin turno) → la caja que
//     "recibe el efectivo de sala" en ese momento (la primera que se abrió)
async function sessionTotals(s, endAt) {
    const start = new Date(s.openedAt)
    const end = new Date(endAt)
    const [overlap, movements, payments, refunded] = await Promise.all([
        CashSession.find({ tenantId: s.tenantId, branchId: s.branchId, openedAt: { $lt: end }, $or: [{ closedAt: null }, { closedAt: { $gt: start } }] })
            .select("_id deviceId openedAt closedAt receivesFloor").lean(),
        CashMovement.find({ tenantId: s.tenantId, sessionId: s._id, voidedAt: null }).select("type amountCents").lean(),
        Payment.find({ tenantId: s.tenantId, branchId: s.branchId, status: "succeeded", createdAt: { $gte: start, $lt: end } })
            .select("method amountCents tipCents deviceId paidAt createdAt").limit(50000).lean(),
        Payment.find({ tenantId: s.tenantId, branchId: s.branchId, "refunds.at": { $gte: start, $lt: end } })
            .select("method deviceId refunds").limit(20000).lean(),
    ])
    const ownerOf = (deviceId, t) => {
        const within = (x) => new Date(x.openedAt) <= t && (!x.closedAt || new Date(x.closedAt) > t)
        const own = deviceId && overlap.find((x) => String(x.deviceId) === String(deviceId) && within(x))
        if (own) return String(own._id)
        const floor = overlap.find((x) => x.receivesFloor && within(x))
        return floor ? String(floor._id) : null
    }
    const me = String(s._id)
    const t = { cashInCents: 0, cashRefundCents: 0, cardCents: 0, qrCents: 0, otherCents: 0, tipCashCents: 0, tipCardCents: 0, expenseCents: 0, withdrawalCents: 0, incomeCents: 0, tipPayoutCents: 0, payments: 0 }
    for (const p of payments) {
        if (ownerOf(p.deviceId, new Date(p.paidAt || p.createdAt)) !== me) continue
        t.payments++
        if (p.method === "cash") { t.cashInCents += p.amountCents + (p.tipCents || 0); t.tipCashCents += p.tipCents || 0 }
        else {
            t[p.method === "card" ? "cardCents" : p.method === "qr" ? "qrCents" : "otherCents"] += p.amountCents
            t.tipCardCents += p.tipCents || 0
        }
    }
    for (const p of refunded) {
        for (const r of p.refunds || []) {
            const at = new Date(r.doneAt || r.at)
            if (r.status !== "succeeded" || at < start || at >= end || ownerOf(p.deviceId, at) !== me) continue
            if (p.method === "cash") t.cashRefundCents += r.amountCents
            else { const k = p.method === "card" ? "cardCents" : p.method === "qr" ? "qrCents" : "otherCents"; t[k] = Math.max(0, t[k] - r.amountCents) }
        }
    }
    for (const m of movements) {
        if (m.type === "expense") t.expenseCents += m.amountCents
        else if (m.type === "withdrawal") t.withdrawalCents += m.amountCents
        else if (m.type === "income") t.incomeCents += m.amountCents
        else if (m.type === "tip_payout") t.tipPayoutCents += m.amountCents
    }
    const expectedCents = s.openingCents + t.cashInCents - t.cashRefundCents + t.incomeCents - t.expenseCents - t.withdrawalCents - t.tipPayoutCents
    return { totals: t, expectedCents }
}

// Conteo por billetes y monedas: valores de la moneda, cantidades enteras y total que coincide
function denomsProblem(denoms, currency, total) {
    if (!denoms) return null
    const allowed = new Set(DENOMS[currency] || [])
    const seen = new Set()
    let sum = 0
    for (const d of denoms) {
        if (!allowed.has(d.valueCents) || seen.has(d.valueCents)) return "INVALID_DENOMS"
        seen.add(d.valueCents)
        sum += d.valueCents * d.qty
    }
    return sum === total ? null : "DENOMS_MISMATCH"
}

const movementOut = (m) => ({
    id: String(m._id), type: m.type, amountCents: m.amountCents, category: m.category || null, supplier: m.supplier || "", note: m.note || "",
    by: m.by?.name || "", secondBy: m.secondBy?.name || null, at: m.at,
    voided: !!m.voidedAt, voidedBy: m.voidedBy?.name || null, voidReason: m.voidReason || null,
})

// ═════════════════════════════════════════════════════════════════════════════
//  Equipo del local: abrir, mover, cerrar (Caja / Encargado habilitado o el dueño)
// ═════════════════════════════════════════════════════════════════════════════
const deviceManager = async (req, res, next) => {
    try {
        const settings = await loadCash(req.device.tenantId)
        const isOwner = req.staff.role === "admin"
        if (!isOwner && !(settings.managers === "admin_encargado" && settings.managerBranchIds.includes(String(req.device.branchId)))) {
            return res.status(403).json({ code: "FORBIDDEN" })
        }
        req.cash = settings
        req.scope = {
            tenantId: req.device.tenantId, branchId: String(req.device.branchId), tz: req.branch.timezone, branchName: req.branch.name,
            actor: { id: oid(req.staff.id), name: req.staff.name, role: req.staff.role }, isOwner,
        }
        next()
    } catch (error) { return fail(res, "Cash deviceManager", error) }
}
const mgr = [deviceLimiter, deviceAuth, requireStaff(MANAGER_ROLES), deviceManager]

// Cada acción con la clave de quien está en el equipo. Sin internet no se toca la caja.
const signed = (schema, fn) => async (req, res) => {
    if (req.offline) return res.status(409).json({ code: "NEEDS_INTERNET" })
    const { pin, ...body } = req.body || {}
    if (typeof pin !== "string" || !EMPLOYEE_PIN_REGEX.test(pin)) return bad(res)
    const parsed = schema.safeParse(body)
    if (!parsed.success) return bad(res)
    try {
        const check = await checkEmployeePin(req.staff.id, req.device.tenantId, pin)
        if (!check.ok) return res.status(check.status).json(check.body)
        return send(res, await fn(req, parsed.data))
    } catch (error) { return fail(res, "Cash action", error) }
}

// Estado: cajas del local y su turno abierto (SIN lo que debería haber)
cashRouter.get("/device/cash/state", ...mgr, async (req, res) => {
    try {
        const { tenantId, branchId } = req.scope
        const [devices, open, viewer] = await Promise.all([
            Device.find({ tenantId, branchId, kind: "caja", status: "active" }).select("name").sort({ createdAt: 1 }).lean(),
            CashSession.find({ tenantId, branchId, status: "open" }).lean(),
            Employee.findOne({ _id: req.staff.id, tenantId }).select("+balancePinHash balancePinLockedUntil").lean(),
        ])
        const movements = open.length ? await CashMovement.find({ tenantId, sessionId: { $in: open.map((s) => s._id) } }).sort({ at: 1 }).limit(2000).lean() : []
        const lastClosed = await Promise.all(devices.map((d) => CashSession.findOne({ tenantId, deviceId: d._id, status: "closed" }).sort({ closedAt: -1 })
            .select("closedAt closedBy countedCents diffCents leftCents takeOutCents closeNote").lean()))
        // Caja abierta de un día para otro: un aviso al dueño (una sola vez)
        for (const s of open) {
            if (!s.staleAlerted && Date.now() - new Date(s.openedAt).getTime() > STALE_OPEN_MS) {
                const r = await CashSession.updateOne({ _id: s._id, staleAlerted: false }, { $set: { staleAlerted: true } })
                if (r.modifiedCount) alert(req.cash, { heading: "Caja abierta desde hace más de 16 horas", restaurant: req.cash.restaurant, rows: [["Local", req.scope.branchName], ["Caja", s.deviceName], ["Abrió", `${s.openedBy?.name} · ${new Date(s.openedAt).toLocaleString("es-ES", { timeZone: req.scope.tz })}`]] })
            }
        }
        const op = openingFor(req.cash, branchId)
        return res.status(200).json({
            currency: serverCurrency(), timezone: req.scope.tz, denoms: DENOMS[serverCurrency()] || [],
            opening: { mode: op.mode, fixedCents: op.mode === "fixed" ? op.fixedCents : null },
            twoSigCents: req.cash.twoSigCents, categories: EXPENSE_CATEGORIES, currentDeviceId: String(req.device._id),
            canBalance: req.cash.balanceViewerIds.includes(String(req.staff.id)) && !!viewer?.balancePinHash,
            registers: devices.map((d, i) => {
                const s = open.find((x) => String(x.deviceId) === String(d._id))
                const last = lastClosed[i]
                return {
                    deviceId: String(d._id), name: d.name,
                    session: s ? {
                        id: String(s._id), openedAt: s.openedAt, openedBy: s.openedBy?.name || "", openingMode: s.openingMode, openingCents: s.openingCents,
                        openingDiffCents: s.openingDiffCents, receivesFloor: !!s.receivesFloor,
                        movements: movements.filter((m) => String(m.sessionId) === String(s._id)).map(movementOut),
                    } : null,
                    lastClosed: last ? { closedAt: last.closedAt, closedBy: last.closedBy?.name || "", countedCents: last.countedCents, diffCents: last.diffCents, leftCents: last.leftCents } : null,
                }
            }),
        })
    } catch (error) { return fail(res, "Cash state", error) }
})

const centsIn = (min = 0) => z.number().int().min(min).max(MAX_CENTS)
const denomsIn = z.array(z.strictObject({ valueCents: z.number().int().min(1).max(MAX_CENTS), qty: z.number().int().min(0).max(100000) })).max(20)
const openIn = z.strictObject({ deviceId: objectId, countedCents: centsIn().optional(), denoms: denomsIn.optional() })

cashRouter.post("/device/cash/open", ...mgr, signed(openIn, async (req, d) => {
    const { tenantId, branchId } = req.scope
    const device = await Device.findOne({ _id: d.deviceId, tenantId, branchId, kind: "caja", status: "active" }).select("name").lean()
    if (!device) return { status: 404, body: { code: "NOT_FOUND" } }
    const op = openingFor(req.cash, branchId)
    const currency = serverCurrency()
    let openingCents
    if (op.mode === "fixed") openingCents = op.fixedCents
    else {
        if (!Number.isInteger(d.countedCents)) return { status: 400, body: { code: "COUNT_REQUIRED" } }
        const p = denomsProblem(d.denoms, currency, d.countedCents)
        if (p) return { status: 400, body: { code: p } }
        openingCents = d.countedCents
    }
    // Lo que tendría que haber al abrir: lo que dejó el turno anterior de esta caja (o el monto fijo)
    const prev = op.mode === "fixed" ? null : await CashSession.findOne({ tenantId, deviceId: device._id, status: "closed" }).sort({ closedAt: -1 }).select("leftCents").lean()
    const expectedOpeningCents = op.mode === "fixed" ? op.fixedCents : (prev?.leftCents ?? null)
    const floorTaken = await CashSession.exists({ tenantId, branchId, status: "open", receivesFloor: true })
    try {
        const s = await CashSession.create({
            tenantId, branchId, deviceId: device._id, deviceName: device.name, currency, status: "open", receivesFloor: !floorTaken,
            openedAt: new Date(), openedBy: req.scope.actor, openingMode: op.mode, openingCents, expectedOpeningCents,
            openingDiffCents: expectedOpeningCents === null ? 0 : openingCents - expectedOpeningCents,
            openingDenoms: op.mode === "counted" ? d.denoms || [] : [],
        })
        console.info(`Caja abierta · ${device.name} · ${money(openingCents, currency)} · por ${req.staff.name}`)
        return { status: 201, body: { sessionId: String(s._id), openingCents, openingDiffCents: s.openingDiffCents, expectedOpeningCents } }
    } catch (error) {
        if (error?.code === 11000) return { status: 409, body: { code: "CASH_ALREADY_OPEN" } }
        throw error
    }
}))

const movementIn = z.strictObject({
    type: z.enum(["expense", "withdrawal", "income", "tip_payout"]),
    amountCents: centsIn(1),
    category: z.enum(EXPENSE_CATEGORIES).optional(),
    supplier: z.string().trim().max(80).refine(noCtrl).optional(),
    note: z.string().trim().max(200).refine(noCtrl).optional(),
    secondEmployeeId: objectId.optional(),
    secondPin: z.string().regex(EMPLOYEE_PIN_REGEX).optional(),
}).refine((v) => v.type !== "expense" || !!v.category, "El gasto necesita categoría")

const validSession = (req, res, next) => (OBJECT_ID.test(req.params.sessionId || "") ? next() : res.status(404).json({ code: "NOT_FOUND" }))
const openSessionOf = (req) => CashSession.findOne({ _id: req.params.sessionId, tenantId: req.scope.tenantId, branchId: req.scope.branchId, status: "open" }).lean()

cashRouter.post("/device/cash/:sessionId/movements", ...mgr, validSession, signed(movementIn, async (req, d) => {
    const s = await openSessionOf(req)
    if (!s) return { status: 404, body: { code: "CASH_NOT_OPEN" } }
    // Retiro grande: necesita una segunda persona (otra, con su clave) que lo confirme
    let secondBy = null
    if (d.type === "withdrawal" && req.cash.twoSigCents > 0 && d.amountCents >= req.cash.twoSigCents) {
        if (!d.secondEmployeeId || !d.secondPin) return { status: 409, body: { code: "SECOND_SIGNATURE_REQUIRED", fromCents: req.cash.twoSigCents } }
        if (d.secondEmployeeId === req.staff.id) return { status: 400, body: { code: "SECOND_SIGNER_SAME" } }
        const second = await Employee.findOne({ _id: d.secondEmployeeId, tenantId: req.scope.tenantId, active: true, role: { $in: MANAGER_ROLES }, $or: [{ role: "admin" }, { branchIds: req.scope.branchId }] }).select("name role").lean()
        if (!second) return { status: 401, body: { code: "PIN_INVALID" } }
        const check = await checkEmployeePin(d.secondEmployeeId, req.scope.tenantId, d.secondPin)
        if (!check.ok) return { status: check.status, body: { ...check.body, second: true } }
        secondBy = actorOf(second)
    }
    const m = await CashMovement.create({
        tenantId: s.tenantId, branchId: s.branchId, sessionId: s._id, type: d.type, amountCents: d.amountCents,
        category: d.type === "expense" ? d.category : null, supplier: d.supplier || "", note: d.note || "",
        by: req.scope.actor, secondBy, at: new Date(),
    })
    if (d.type === "withdrawal" && req.cash.twoSigCents > 0 && d.amountCents >= req.cash.twoSigCents) {
        alert(req.cash, { heading: `Retiro de ${money(d.amountCents, s.currency)} de la caja`, restaurant: req.cash.restaurant, rows: [["Local", req.scope.branchName], ["Caja", s.deviceName], ["Retiró", req.staff.name], ["Confirmó", secondBy?.name || "—"], ["Nota", d.note || "—"]] })
    }
    return { status: 201, body: { movement: movementOut(m.toObject ? m.toObject() : m) } }
}))

const voidIn = z.strictObject({ reason: z.string().trim().min(3).max(200).refine(noCtrl) })
const validMovement = (req, res, next) => (OBJECT_ID.test(req.params.movementId || "") ? next() : res.status(404).json({ code: "NOT_FOUND" }))
cashRouter.post("/device/cash/:sessionId/movements/:movementId/void", ...mgr, validSession, validMovement, signed(voidIn, async (req, d) => {
    const s = await openSessionOf(req)
    if (!s) return { status: 409, body: { code: "CASH_NOT_OPEN" } } // cerrada: solo el dueño ajusta
    const m = await CashMovement.findOneAndUpdate(
        { _id: req.params.movementId, tenantId: s.tenantId, sessionId: s._id, voidedAt: null },
        { $set: { voidedAt: new Date(), voidedBy: req.scope.actor, voidReason: d.reason } },
        { returnDocument: "after" }
    ).lean()
    return m ? { status: 200, body: { ok: true } } : { status: 404, body: { code: "NOT_FOUND" } }
}))

// ── Cierre ciego ─────────────────────────────────────────────────────────────
// Se manda lo contado (y lo que se saca). Recién en la respuesta aparece cuánto
// tendría que haber y la diferencia: lo contado ya quedó firmado y no se cambia.
const closeIn = z.strictObject({ countedCents: centsIn(), denoms: denomsIn.optional(), takeOutCents: centsIn().optional() })
cashRouter.post("/device/cash/:sessionId/close", ...mgr, validSession, signed(closeIn, async (req, d) => {
    const s = await openSessionOf(req)
    if (!s) return { status: 404, body: { code: "CASH_NOT_OPEN" } }
    const p = denomsProblem(d.denoms, s.currency, d.countedCents)
    if (p) return { status: 400, body: { code: p } }
    // La caja que recibe el efectivo de sala no se cierra con mesas abiertas ni avisos sin revisar
    if (s.receivesFloor) {
        const others = await CashSession.countDocuments({ tenantId: s.tenantId, branchId: s.branchId, status: "open", _id: { $ne: s._id } })
        if (!others) {
            if (req.cash.blockOpenTables) {
                const openTables = await TableSession.countDocuments({ tenantId: s.tenantId, branchId: s.branchId, status: "open" })
                if (openTables) return { status: 409, body: { code: "OPEN_TABLES", count: openTables } }
            }
            const conflicts = await DeviceConflict.countDocuments({ tenantId: s.tenantId, branchId: s.branchId, status: "open" })
            if (conflicts) return { status: 409, body: { code: "OPEN_CONFLICTS", count: conflicts } }
        }
    }
    const now = new Date()
    const { totals, expectedCents } = await sessionTotals(s, now)
    const op = openingFor(req.cash, s.branchId)
    // Lo que queda para el próximo turno: con monto fijo, el monto fijo (el resto se saca); si no, lo contado menos lo que se saca
    let takeOutCents = d.takeOutCents || 0
    if (op.mode === "fixed") takeOutCents = Math.max(0, d.countedCents - op.fixedCents)
    if (takeOutCents > d.countedCents) return { status: 400, body: { code: "TAKEOUT_TOO_HIGH" } }
    const leftCents = d.countedCents - takeOutCents
    const diffCents = d.countedCents - expectedCents
    const closed = await CashSession.findOneAndUpdate(
        { _id: s._id, status: "open" },
        { $set: { status: "closed", closedAt: now, closedBy: req.scope.actor, countedCents: d.countedCents, closingDenoms: d.denoms || [], expectedCents, diffCents, takeOutCents, leftCents, totals, diffAlerted: Math.abs(diffCents) > req.cash.diffAlertCents } },
        { returnDocument: "after", runValidators: true }
    ).lean()
    if (!closed) return { status: 409, body: { code: "CASH_NOT_OPEN" } }
    // Si cerraba la que recibe el efectivo de sala y hay otra abierta, pasa a esa
    if (s.receivesFloor) {
        const next = await CashSession.findOne({ tenantId: s.tenantId, branchId: s.branchId, status: "open" }).sort({ openedAt: 1 }).select("_id").lean()
        if (next) await CashSession.updateOne({ _id: next._id }, { $set: { receivesFloor: true } })
    }
    const needsNote = Math.abs(diffCents) > req.cash.diffAlertCents
    if (needsNote) {
        alert(req.cash, {
            heading: `Cierre de caja con ${diffCents < 0 ? "faltante" : "sobrante"} de ${money(Math.abs(diffCents), s.currency)}`, restaurant: req.cash.restaurant,
            rows: [["Local", req.scope.branchName], ["Caja", s.deviceName], ["Cerró", req.staff.name], ["Contado", money(d.countedCents, s.currency)], ["Tendría que haber", money(expectedCents, s.currency)]],
            note: "Quien cerró tiene que explicar la diferencia. La ves en el panel, en Caja.",
        })
    }
    console.info(`Caja cerrada · ${s.deviceName} · diferencia ${money(diffCents, s.currency)} · por ${req.staff.name}`)
    return { status: 200, body: { countedCents: d.countedCents, expectedCents, diffCents, takeOutCents, leftCents, needsNote, totals } }
}))

// Explicación de la diferencia (una vez, hasta 24 h después del cierre)
const noteIn = z.strictObject({ note: z.string().trim().min(3).max(400).refine(noCtrl) })
cashRouter.post("/device/cash/:sessionId/note", ...mgr, validSession, signed(noteIn, async (req, d) => {
    const r = await CashSession.updateOne(
        { _id: req.params.sessionId, tenantId: req.scope.tenantId, branchId: req.scope.branchId, status: "closed", closeNote: "", closedAt: { $gte: new Date(Date.now() - 24 * 3600e3) } },
        { $set: { closeNote: d.note, noteBy: req.scope.actor } }
    )
    return r.modifiedCount ? { status: 200, body: { ok: true } } : { status: 409, body: { code: "NOTE_NOT_ALLOWED" } }
}))

// ═════════════════════════════════════════════════════════════════════════════
//  Balances
// ═════════════════════════════════════════════════════════════════════════════
// hideOpen: en el equipo, de un turno ABIERTO no se muestra cuánto debería haber
// (si no, quien va a cerrar podría mirarlo antes de contar).
async function balance(scope, from, to, { hideOpen = false } = {}) {
    const currency = serverCurrency()
    const start = new Date(T.localToUtc(from, "00:00", scope.tz))
    const end = new Date(T.localToUtc(T.addDays(to, 1), "00:00", scope.tz))
    const sessions = await CashSession.find({ tenantId: scope.tenantId, branchId: scope.branchId, openedAt: { $gte: start, $lt: end } }).sort({ openedAt: 1 }).limit(2000).lean()
    const movements = sessions.length ? await CashMovement.find({ tenantId: scope.tenantId, sessionId: { $in: sessions.map((s) => s._id) } }).sort({ at: 1 }).limit(20000).lean() : []
    const rows = []
    for (const s of sessions) {
        let totals = s.totals
        let expected = s.expectedCents
        if (s.status === "open") {
            const live = await sessionTotals(s, new Date())
            totals = live.totals
            expected = hideOpen ? null : live.expectedCents
            if (hideOpen) totals = { ...totals, cashInCents: null, cashRefundCents: null, tipCashCents: null }
        }
        const adj = movements.filter((m) => String(m.sessionId) === String(s._id) && !m.voidedAt && m.type.startsWith("adjustment"))
        rows.push({
            id: String(s._id), date: T.ymdIn(scope.tz, new Date(s.openedAt).getTime()), register: s.deviceName, status: s.status, receivesFloor: !!s.receivesFloor,
            openedAt: s.openedAt, openedBy: s.openedBy?.name || "", openingMode: s.openingMode, openingCents: s.openingCents, openingDiffCents: s.openingDiffCents,
            closedAt: s.closedAt, closedBy: s.closedBy?.name || "", countedCents: s.countedCents, expectedCents: expected, diffCents: s.status === "closed" ? s.diffCents : null,
            takeOutCents: s.takeOutCents, leftCents: s.leftCents, closeNote: s.closeNote || "", noteBy: s.noteBy?.name || "",
            adjustmentCents: adj.reduce((n, m) => n + (m.type === "adjustment_in" ? m.amountCents : -m.amountCents), 0),
            totals,
        })
    }
    const sum = (k) => rows.reduce((n, r) => n + (r.totals?.[k] || 0), 0)
    const valid = movements.filter((m) => !m.voidedAt)
    const byCategory = {}
    for (const m of valid.filter((x) => x.type === "expense")) byCategory[m.category || "otros"] = (byCategory[m.category || "otros"] || 0) + m.amountCents
    const byDay = {}
    for (const r of rows) {
        const d = (byDay[r.date] ||= { date: r.date, sessions: 0, cashInCents: 0, cardCents: 0, qrCents: 0, otherCents: 0, expenseCents: 0, withdrawalCents: 0, diffCents: 0 })
        d.sessions++
        for (const k of ["cashInCents", "cardCents", "qrCents", "otherCents", "expenseCents", "withdrawalCents"]) d[k] += r.totals?.[k] || 0
        d.diffCents += r.diffCents || 0
    }
    return {
        currency, timezone: scope.tz, branchName: scope.branchName, from, to, generatedAt: new Date(),
        summary: {
            sessions: rows.length, open: rows.filter((r) => r.status === "open").length,
            cashInCents: sum("cashInCents"), cashRefundCents: sum("cashRefundCents"), cardCents: sum("cardCents"), qrCents: sum("qrCents"), otherCents: sum("otherCents"),
            tipCashCents: sum("tipCashCents"), tipCardCents: sum("tipCardCents"),
            expenseCents: sum("expenseCents"), withdrawalCents: sum("withdrawalCents"), incomeCents: sum("incomeCents"), tipPayoutCents: sum("tipPayoutCents"),
            diffCents: rows.reduce((n, r) => n + (r.diffCents || 0), 0), adjustmentCents: rows.reduce((n, r) => n + r.adjustmentCents, 0),
            takeOutCents: rows.reduce((n, r) => n + (r.takeOutCents || 0), 0),
        },
        expensesByCategory: Object.entries(byCategory).map(([category, cents]) => ({ category, cents })).sort((a, b) => b.cents - a.cents),
        byDay: Object.values(byDay),
        sessions: rows,
        movements: movements.map((m) => ({ ...movementOut(m), sessionId: String(m.sessionId), register: sessions.find((s) => String(s._id) === String(m.sessionId))?.deviceName || "" })),
    }
}

// ── PDF (lo arma el servidor con los datos guardados) ────────────────────────
const TYPE_TEXT = { expense: "Gasto", withdrawal: "Retiro", income: "Ingreso", tip_payout: "Propinas pagadas", adjustment_in: "Ajuste (+)", adjustment_out: "Ajuste (−)" }
const CAT_TEXT = { proveedores: "Proveedores", insumos: "Insumos", limpieza: "Limpieza", mantenimiento: "Mantenimiento", personal: "Personal", servicios: "Servicios", otros: "Otros" }
function fontPath(weight) {
    try { return require.resolve(`@fontsource/geist/files/geist-latin-${weight}-normal.woff`) } catch { return null }
}
function balancePdf(res, data, restaurant) {
    const PDFDocument = require("pdfkit")
    const doc = new PDFDocument({ size: "A4", margin: 44, info: { Title: `Balance de caja ${data.from} a ${data.to}`, Author: restaurant || "DeepDev" } })
    const regular = fontPath(400), medium = fontPath(500), bold = fontPath(600)
    if (regular && medium && bold) { doc.registerFont("R", regular); doc.registerFont("M", medium); doc.registerFont("B", bold) }
    const F = (w) => (regular ? w : w === "R" ? "Helvetica" : "Helvetica-Bold")
    const m = (c) => (c === null || c === undefined ? "—" : money(c, data.currency))
    const tz = data.timezone
    const time = (d) => (d ? new Intl.DateTimeFormat("es-ES", { timeZone: tz, day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).format(new Date(d)) : "—")
    const W = doc.page.width - 88
    const line = () => { doc.moveTo(44, doc.y).lineTo(44 + W, doc.y).lineWidth(0.5).strokeColor("#C9D3DC").stroke(); doc.moveDown(0.4) }
    const ensure = (h) => { if (doc.y + h > doc.page.height - 60) doc.addPage() }
    const heading = (t) => { ensure(60); doc.moveDown(0.8).font(F("B")).fontSize(12).fillColor("#0A1421").text(t); doc.moveDown(0.3); line() }
    // Tabla simple: columnas con ancho relativo y alineación
    const table = (cols, rows) => {
        const widths = cols.map((c) => (c.w * W))
        const drawRow = (cells, font, color) => {
            const h = Math.max(...cells.map((c, i) => doc.font(font).fontSize(8.5).heightOfString(String(c ?? ""), { width: widths[i] - 6 }))) + 6
            ensure(h + 4)
            const y = doc.y
            let x = 44
            cells.forEach((c, i) => { doc.font(font).fontSize(8.5).fillColor(color).text(String(c ?? ""), x, y + 3, { width: widths[i] - 6, align: cols[i].align || "left" }); x += widths[i] })
            doc.y = y + h
            doc.moveTo(44, doc.y).lineTo(44 + W, doc.y).lineWidth(0.3).strokeColor("#E2E8EE").stroke()
            doc.x = 44
        }
        drawRow(cols.map((c) => c.t), F("M"), "#5B6874")
        for (const r of rows) drawRow(r, F("R"), "#0A1421")
        doc.moveDown(0.4)
    }

    res.set("Content-Type", "application/pdf")
    res.set("Content-Disposition", `attachment; filename="balance-caja-${data.from}-a-${data.to}.pdf"`)
    res.set("Cache-Control", "no-store")
    doc.pipe(res)
    doc.font(F("M")).fontSize(9).fillColor("#5B6874").text(`${restaurant || ""} · ${data.branchName}`.trim())
    doc.moveDown(0.2).font(F("B")).fontSize(22).fillColor("#0A1421").text("Balance de caja")
    doc.font(F("R")).fontSize(10).fillColor("#0A1421").text(`Del ${data.from.split("-").reverse().join("/")} al ${data.to.split("-").reverse().join("/")}`)
    doc.font(F("R")).fontSize(8).fillColor("#5B6874").text(`Generado el ${new Intl.DateTimeFormat("es-ES", { timeZone: tz, dateStyle: "long", timeStyle: "short" }).format(new Date(data.generatedAt))} (${tz})`)
    const s = data.summary
    heading("Resumen")
    table([{ t: "Concepto", w: 0.6 }, { t: "Importe", w: 0.4, align: "right" }], [
        ["Cobros en efectivo (con propinas)", m(s.cashInCents)], ["Devoluciones en efectivo", m(s.cashRefundCents)],
        ["Cobros con tarjeta", m(s.cardCents)], ["Cobros con QR", m(s.qrCents)], ["Otros cobros", m(s.otherCents)],
        ["Propinas en efectivo", m(s.tipCashCents)], ["Propinas con tarjeta / QR", m(s.tipCardCents)],
        ["Gastos", m(s.expenseCents)], ["Retiros", m(s.withdrawalCents)], ["Ingresos", m(s.incomeCents)], ["Propinas pagadas", m(s.tipPayoutCents)],
        ["Sacado al cerrar", m(s.takeOutCents)], ["Diferencias de cierre (suma)", m(s.diffCents)], ["Ajustes del dueño", m(s.adjustmentCents)],
        ["Turnos de caja", `${s.sessions}${s.open ? ` (${s.open} ${s.open === 1 ? "abierto" : "abiertos"})` : ""}`],
    ])
    if (data.expensesByCategory.length) {
        heading("Gastos por categoría")
        table([{ t: "Categoría", w: 0.6 }, { t: "Importe", w: 0.4, align: "right" }], data.expensesByCategory.map((x) => [CAT_TEXT[x.category] || x.category, m(x.cents)]))
    }
    if (data.byDay.length > 1) {
        heading("Por día")
        table([{ t: "Día", w: 0.16 }, { t: "Efectivo", w: 0.14, align: "right" }, { t: "Tarjeta", w: 0.14, align: "right" }, { t: "QR", w: 0.12, align: "right" }, { t: "Gastos", w: 0.14, align: "right" }, { t: "Retiros", w: 0.14, align: "right" }, { t: "Diferencia", w: 0.16, align: "right" }],
            data.byDay.map((d) => [d.date.split("-").reverse().join("/"), m(d.cashInCents), m(d.cardCents), m(d.qrCents), m(d.expenseCents), m(d.withdrawalCents), m(d.diffCents)]))
    }
    heading("Turnos de caja")
    table([{ t: "Caja", w: 0.13 }, { t: "Abrió", w: 0.17 }, { t: "Apertura", w: 0.11, align: "right" }, { t: "Cerró", w: 0.17 }, { t: "Contado", w: 0.11, align: "right" }, { t: "Debía haber", w: 0.11, align: "right" }, { t: "Diferencia", w: 0.1, align: "right" }, { t: "Queda", w: 0.1, align: "right" }],
        data.sessions.map((r) => [r.register, `${time(r.openedAt)} ${r.openedBy}`, m(r.openingCents), r.closedAt ? `${time(r.closedAt)} ${r.closedBy}` : "Abierta", m(r.countedCents), m(r.expectedCents), m(r.diffCents), m(r.leftCents)]))
    const notes = data.sessions.filter((r) => r.closeNote)
    if (notes.length) {
        heading("Explicaciones de diferencias")
        table([{ t: "Caja", w: 0.2 }, { t: "Cierre", w: 0.2 }, { t: "Explicación", w: 0.6 }], notes.map((r) => [r.register, time(r.closedAt), `${r.closeNote} (${r.noteBy})`]))
    }
    if (data.movements.length) {
        heading("Movimientos")
        table([{ t: "Fecha", w: 0.13 }, { t: "Caja", w: 0.12 }, { t: "Tipo", w: 0.14 }, { t: "Detalle", w: 0.31 }, { t: "Firmó", w: 0.16 }, { t: "Importe", w: 0.14, align: "right" }],
            data.movements.map((x) => [time(x.at), x.register, TYPE_TEXT[x.type] || x.type, [x.category ? CAT_TEXT[x.category] : "", x.supplier, x.note, x.voided ? `ANULADO: ${x.voidReason}` : ""].filter(Boolean).join(" · "), [x.by, x.secondBy].filter(Boolean).join(" + "), m(x.amountCents)]))
    }
    doc.end()
}

// ── CSV ──────────────────────────────────────────────────────────────────────
const csvCell = (v) => { let s = String(v ?? ""); if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; return /[";\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s }
const dec = (c) => (c === null || c === undefined ? "" : (c / 100).toFixed(2).replace(".", ","))
function balanceCsv(res, data) {
    const rows = [["Caja", "Abrió", "Apertura", "Cerró", "Efectivo cobrado", "Tarjeta", "QR", "Otros", "Gastos", "Retiros", "Ingresos", "Propinas pagadas", "Contado", "Debía haber", "Diferencia", "Sacado", "Queda", "Explicación"]]
    for (const r of data.sessions) {
        rows.push([r.register, `${r.openedAt ? new Date(r.openedAt).toISOString() : ""} ${r.openedBy}`, dec(r.openingCents), r.closedAt ? `${new Date(r.closedAt).toISOString()} ${r.closedBy}` : "abierta",
            dec(r.totals?.cashInCents), dec(r.totals?.cardCents), dec(r.totals?.qrCents), dec(r.totals?.otherCents), dec(r.totals?.expenseCents), dec(r.totals?.withdrawalCents), dec(r.totals?.incomeCents), dec(r.totals?.tipPayoutCents),
            dec(r.countedCents), dec(r.expectedCents), dec(r.diffCents), dec(r.takeOutCents), dec(r.leftCents), r.closeNote])
    }
    rows.push([])
    rows.push(["Movimientos"])
    rows.push(["Fecha", "Caja", "Tipo", "Categoría", "Proveedor", "Nota", "Firmó", "Segunda firma", "Importe", "Anulado"])
    for (const m of data.movements) rows.push([new Date(m.at).toISOString(), m.register, TYPE_TEXT[m.type] || m.type, m.category ? CAT_TEXT[m.category] : "", m.supplier, m.note, m.by, m.secondBy || "", dec(m.amountCents), m.voided ? `sí: ${m.voidReason}` : ""])
    res.set("Content-Type", "text/csv; charset=utf-8")
    res.set("Content-Disposition", `attachment; filename="balance-caja-${data.from}-a-${data.to}.csv"`)
    res.set("Cache-Control", "no-store")
    return res.status(200).send("﻿" + rows.map((r) => r.map(csvCell).join(";")).join("\r\n"))
}

const rangeOk = (from, to, today, maxBack) =>
    T.isYmd(from) && T.isYmd(to) && from <= to && T.daysBetween(from, to) + 1 <= MAX_RANGE_DAYS && to <= T.addDays(today, 1) && T.daysBetween(from, today) <= maxBack

// ── Vista de balances en el equipo: clave de balances, 10 minutos ────────────
const sha256 = (v) => crypto.createHash("sha256").update(v).digest("hex")
const unlockIn = z.strictObject({ pin: z.string().regex(EMPLOYEE_PIN_REGEX) })
cashRouter.post("/device/cash/balance/unlock", unlockLimiter, ...mgr, async (req, res) => {
    if (req.offline) return res.status(409).json({ code: "NEEDS_INTERNET" })
    const parsed = unlockIn.safeParse(req.body)
    if (!parsed.success) return bad(res)
    const { tenantId } = req.scope
    try {
        if (!req.cash.balanceViewerIds.includes(String(req.staff.id))) return res.status(403).json({ code: "FORBIDDEN" })
        const now = new Date()
        // Intento reservado ANTES de verificar (atómico): 5 fallos → 15 min bloqueado
        await Employee.updateOne({ _id: req.staff.id, tenantId, balancePinLockedUntil: { $ne: null, $lte: now } }, { $set: { balancePinFailed: 0, balancePinLockedUntil: null } })
        const slot = await Employee.findOneAndUpdate(
            { _id: req.staff.id, tenantId, active: true, balancePinFailed: { $lt: MAX_BALANCE_ATTEMPTS }, $or: [{ balancePinLockedUntil: null }, { balancePinLockedUntil: { $lte: now } }] },
            { $inc: { balancePinFailed: 1 } }, { returnDocument: "after" }
        ).select("+balancePinHash balancePinFailed").lean()
        if (!slot) return res.status(423).json({ code: "BALANCE_PIN_LOCKED" })
        const ok = slot.balancePinHash && (await verifyPinHash(parsed.data.pin, slot.balancePinHash, EMPLOYEE_PIN_REGEX))
        if (!ok) {
            if (slot.balancePinFailed >= MAX_BALANCE_ATTEMPTS) await Employee.updateOne({ _id: slot._id }, { $set: { balancePinLockedUntil: new Date(now.getTime() + BALANCE_LOCK_MS) } })
            console.warn(`Clave de balances incorrecta 🟠 ${req.staff.name} · equipo ${req.device.name}`)
            return res.status(401).json({ code: "BALANCE_PIN_INVALID", attemptsLeft: Math.max(0, MAX_BALANCE_ATTEMPTS - slot.balancePinFailed) })
        }
        await Employee.updateOne({ _id: slot._id }, { $set: { balancePinFailed: 0, balancePinLockedUntil: null } })
        const token = crypto.randomBytes(32).toString("base64url")
        const expiresAt = new Date(now.getTime() + UNLOCK_MS)
        await BalanceUnlock.create({ tenantId, branchId: req.scope.branchId, deviceId: req.device._id, employeeId: slot._id, tokenHash: sha256(token), expiresAt })
        console.info(`Balances abiertos · ${req.staff.name} · equipo ${req.device.name}`)
        res.set("Cache-Control", "no-store")
        return res.status(200).json({ token, expiresAt })
    } catch (error) { return fail(res, "Cash balance unlock", error) }
})

// El token vale solo en ESTE equipo, para ESTA persona y por 10 minutos
const viewIn = z.strictObject({ token: z.string().min(20).max(100), from: z.string().max(10), to: z.string().max(10) })
async function deviceView(req) {
    const parsed = viewIn.safeParse(req.body)
    if (!parsed.success) return { error: { status: 400, body: { code: "VALIDATION_ERROR" } } }
    const u = await BalanceUnlock.findOne({ tokenHash: sha256(parsed.data.token), deviceId: req.device._id, employeeId: req.staff.id, expiresAt: { $gt: new Date() } }).lean()
    if (!u || !req.cash.balanceViewerIds.includes(String(req.staff.id))) return { error: { status: 401, body: { code: "BALANCE_LOCKED" } } }
    const today = T.todayIn(req.scope.tz)
    if (!rangeOk(parsed.data.from, parsed.data.to, today, MAX_OWNER_HISTORY_DAYS)) return { error: { status: 400, body: { code: "VALIDATION_ERROR" } } }
    return { data: await balance(req.scope, parsed.data.from, parsed.data.to, { hideOpen: true }), expiresAt: u.expiresAt }
}
cashRouter.post("/device/cash/balance", reportLimiter, ...mgr, async (req, res) => {
    try {
        const r = await deviceView(req)
        if (r.error) return send(res, r.error)
        res.set("Cache-Control", "no-store")
        return res.status(200).json({ ...r.data, expiresAt: r.expiresAt })
    } catch (error) { return fail(res, "Cash device balance", error) }
})
cashRouter.post("/device/cash/balance.pdf", reportLimiter, ...mgr, async (req, res) => {
    try {
        const r = await deviceView(req)
        if (r.error) return send(res, r.error)
        console.info(`Balance PDF · ${req.staff.name} · ${r.data.from} a ${r.data.to} · equipo ${req.device.name}`)
        return balancePdf(res, r.data, req.cash.restaurant)
    } catch (error) { return fail(res, "Cash device pdf", error) }
})
cashRouter.post("/device/cash/balance/lock", ...mgr, async (req, res) => {
    try {
        const token = typeof req.body?.token === "string" ? req.body.token.slice(0, 100) : ""
        if (token) await BalanceUnlock.deleteOne({ tokenHash: sha256(token), deviceId: req.device._id })
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Cash balance lock", error) }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Panel del dueño
// ═════════════════════════════════════════════════════════════════════════════
const settingsIn = z.strictObject({
    managers: z.enum(["admin", "admin_encargado"]),
    managerBranchIds: z.array(objectId).max(20),
    openings: z.array(z.strictObject({ branchId: objectId, mode: z.enum(["counted", "fixed"]), fixedCents: centsIn() })).max(20),
    diffAlertCents: z.number().int().min(0).max(10_000_000),
    twoSigCents: centsIn(),
    alertEmail: z.string().trim().toLowerCase().max(254).regex(/^[^\s@]+@[^\s@]+\.[^\s@]+$/).nullable(),
    balanceViewerIds: z.array(objectId).max(50),
    blockOpenTables: z.boolean(),
})

cashRouter.get("/admin/cash/settings", ...ownerGuards, async (req, res) => {
    try {
        const tenantId = req.tenant.tenantId
        const [settings, branches, people] = await Promise.all([
            loadCash(tenantId),
            Branch.find({ tenantId, status: "active" }).select("name timezone").sort({ name: 1 }).lean(),
            Employee.find({ tenantId, active: true, role: { $in: VIEWER_ROLES } }).select("name role branchIds +balancePinHash").sort({ role: 1, name: 1 }).limit(300).lean(),
        ])
        return res.status(200).json({
            settings: settingsOut(settings), currency: serverCurrency(),
            branches: branches.map((b) => ({ id: String(b._id), name: b.name, timezone: b.timezone, today: T.todayIn(b.timezone) })),
            // Quiénes pueden tener clave de balances (sin la clave, solo si la tienen)
            people: people.map((e) => ({ id: String(e._id), name: e.name, role: e.role, branchIds: (e.branchIds || []).map(String), hasBalancePin: !!e.balancePinHash })),
        })
    } catch (error) { return fail(res, "Cash settings", error) }
})

cashRouter.put("/admin/cash/settings", ...ownerGuards, ownerSign("caja"), async (req, res) => {
    const parsed = settingsIn.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const s = parsed.data
    const tenantId = req.tenant.tenantId
    try {
        const branchIds = [...new Set([...s.managerBranchIds, ...s.openings.map((o) => o.branchId)])]
        if (branchIds.length) {
            const n = await Branch.countDocuments({ _id: { $in: branchIds.map(oid) }, tenantId, status: "active" })
            if (n !== branchIds.length) return res.status(400).json({ code: "INVALID_BRANCHES" })
        }
        const viewers = [...new Set(s.balanceViewerIds)]
        if (viewers.length) {
            const n = await Employee.countDocuments({ _id: { $in: viewers.map(oid) }, tenantId, active: true, role: { $in: VIEWER_ROLES } })
            if (n !== viewers.length) return res.status(400).json({ code: "INVALID_EMPLOYEES" })
        }
        const openings = [...new Map(s.openings.map((o) => [o.branchId, o])).values()].map((o) => ({ branchId: oid(o.branchId), mode: o.mode, fixedCents: o.mode === "fixed" ? o.fixedCents : 0 }))
        await Tenant.updateOne({ _id: tenantId }, { $set: { cash: {
            managers: s.managers, managerBranchIds: s.managers === "admin_encargado" ? [...new Set(s.managerBranchIds)].map(oid) : [],
            openings, diffAlertCents: s.diffAlertCents, twoSigCents: s.twoSigCents, alertEmail: s.alertEmail || null,
            balanceViewerIds: viewers.map(oid), blockOpenTables: s.blockOpenTables, updatedAt: new Date(),
        } } }, { runValidators: true })
        // Quien deja de ver balances: se cierran sus vistas abiertas
        await BalanceUnlock.deleteMany({ tenantId, employeeId: { $nin: viewers.map(oid) } })
        await audit(req, "caja", "ok", `caja: gestiona ${s.managers} · ${viewers.length} con clave de balances · doble firma desde ${s.twoSigCents} · margen ${s.diffAlertCents}`)
        return res.status(200).json({ settings: settingsOut(await loadCash(tenantId)) })
    } catch (error) { return fail(res, "Cash settings save", error) }
})

// Clave de balances de una persona: la pone el dueño con ella al lado. Tiene que ser
// distinta de su clave de trabajo (si no, no sirve de nada).
const balancePinIn = z.strictObject({ newPin: z.string().regex(EMPLOYEE_PIN_REGEX) })
cashRouter.post("/admin/cash/balance-pin/:employeeId", ...ownerGuards, validId("employeeId"), ownerSign("caja"), async (req, res) => {
    const parsed = balancePinIn.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    if (isWeakPin(parsed.data.newPin)) return res.status(400).json({ code: "WEAK_PIN" })
    try {
        const emp = await Employee.findOne({ _id: req.params.employeeId, tenantId: req.tenant.tenantId, active: true, role: { $in: VIEWER_ROLES } }).select("+signPinHash name").lean()
        if (!emp) return res.status(404).json({ code: "NOT_FOUND" })
        if (emp.signPinHash && (await verifyPinHash(parsed.data.newPin, emp.signPinHash, EMPLOYEE_PIN_REGEX))) return res.status(400).json({ code: "SAME_AS_WORK_PIN" })
        const balancePinHash = await hashPin(parsed.data.newPin, EMPLOYEE_PIN_REGEX)
        await Employee.updateOne({ _id: emp._id }, { $set: { balancePinHash, balancePinFailed: 0, balancePinLockedUntil: null } })
        await BalanceUnlock.deleteMany({ tenantId: req.tenant.tenantId, employeeId: emp._id })
        await audit(req, "caja", "ok", `clave de balances nueva para ${emp.name}`)
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Cash balance pin", error) }
})
cashRouter.post("/admin/cash/balance-pin/:employeeId/remove", ...ownerGuards, validId("employeeId"), ownerSign("caja"), async (req, res) => {
    try {
        const r = await Employee.updateOne({ _id: req.params.employeeId, tenantId: req.tenant.tenantId }, { $set: { balancePinHash: null, balancePinFailed: 0, balancePinLockedUntil: null } })
        if (!r.matchedCount) return res.status(404).json({ code: "NOT_FOUND" })
        await BalanceUnlock.deleteMany({ tenantId: req.tenant.tenantId, employeeId: req.params.employeeId })
        await audit(req, "caja", "ok", `clave de balances quitada a ${req.params.employeeId}`)
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Cash balance pin remove", error) }
})

const ownerBranch = async (req, res, next) => {
    try {
        const branch = await Branch.findOne({ _id: req.params.branchId, tenantId: req.tenant.tenantId, status: "active" }).select("name timezone").lean()
        if (!branch) return res.status(404).json({ code: "NOT_FOUND" })
        req.scope = { tenantId: req.tenant.tenantId, branchId: String(branch._id), tz: branch.timezone, branchName: branch.name }
        next()
    } catch (error) { return fail(res, "Cash ownerBranch", error) }
}
const ownerB = [...ownerGuards, validId("branchId"), ownerBranch]
const ownerRange = (req) => {
    const { from, to } = req.query
    return rangeOk(from, to, T.todayIn(req.scope.tz), MAX_OWNER_HISTORY_DAYS) ? { from, to } : null
}

cashRouter.get("/admin/cash/:branchId/balance", reportLimiter, ...ownerB, async (req, res) => {
    const r = ownerRange(req)
    if (!r) return bad(res)
    try { res.set("Cache-Control", "no-store"); return res.status(200).json(await balance(req.scope, r.from, r.to)) } catch (error) { return fail(res, "Cash owner balance", error) }
})
cashRouter.get("/admin/cash/:branchId/balance.pdf", reportLimiter, ...ownerB, async (req, res) => {
    const r = ownerRange(req)
    if (!r) return bad(res)
    try {
        const data = await balance(req.scope, r.from, r.to)
        const settings = await loadCash(req.tenant.tenantId)
        await audit(req, "caja", "ok", `balance PDF ${req.scope.branchName} ${r.from} a ${r.to}`)
        return balancePdf(res, data, settings.restaurant)
    } catch (error) { return fail(res, "Cash owner pdf", error) }
})
cashRouter.get("/admin/cash/:branchId/balance.csv", reportLimiter, ...ownerB, async (req, res) => {
    const r = ownerRange(req)
    if (!r) return bad(res)
    try {
        const data = await balance(req.scope, r.from, r.to)
        await audit(req, "caja", "ok", `balance CSV ${req.scope.branchName} ${r.from} a ${r.to}`)
        return balanceCsv(res, data)
    } catch (error) { return fail(res, "Cash owner csv", error) }
})

// Ajuste después del cierre (solo el dueño, con motivo): el cierre firmado no se toca
const adjustIn = z.strictObject({ direction: z.enum(["in", "out"]), amountCents: centsIn(1), reason: z.string().trim().min(3).max(200).refine(noCtrl) })
cashRouter.post("/admin/cash/sessions/:sessionId/adjust", ...ownerGuards, validSession, ownerSign("caja"), async (req, res) => {
    const parsed = adjustIn.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    try {
        const s = await CashSession.findOne({ _id: req.params.sessionId, tenantId: req.tenant.tenantId, status: "closed" }).lean()
        if (!s) return res.status(404).json({ code: "NOT_FOUND" })
        await CashMovement.create({
            tenantId: s.tenantId, branchId: s.branchId, sessionId: s._id, type: parsed.data.direction === "in" ? "adjustment_in" : "adjustment_out",
            amountCents: parsed.data.amountCents, note: parsed.data.reason, by: { id: req.owner.empId, name: req.owner.name, role: "admin" }, at: new Date(),
        })
        await audit(req, "caja", "ok", `ajuste ${parsed.data.direction} ${parsed.data.amountCents} en caja ${s.deviceName}: ${parsed.data.reason}`)
        return res.status(201).json({ ok: true })
    } catch (error) { return fail(res, "Cash adjust", error) }
})

module.exports = cashRouter
module.exports.sessionTotals = sessionTotals
module.exports.loadCash = loadCash