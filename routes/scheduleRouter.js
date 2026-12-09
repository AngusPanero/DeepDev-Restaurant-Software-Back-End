// ─────────────────────────────────────────────────────────────────────────────
// Horarios y fichaje del personal.
//
// Quién hace qué (todo se vuelve a validar acá, la interfaz solo muestra):
//   Dueño (/admin, su clave de firma)
//     - activa el módulo, elige quién gestiona y en qué locales, activa el
//       fichaje (radio, precisión, tolerancia) y las horas extra
//     - arma horarios, ausencias y excepciones; publica
//     - ve el resumen de horas (planificado, trabajado, faltas, llegadas tarde
//       y, si lo activó, faltantes y extras) y lo descarga
//     - corrige, anula o carga fichajes, siempre con motivo (queda el original)
//   Caja / Encargado (equipo del local, su clave) — solo si el dueño lo habilitó
//   para ESE local: arma horarios desde hoy en adelante, ausencias desde hoy y
//   ve quién fichó hoy. Nunca la configuración, el resumen de horas ni las extras.
//   Empleado (equipo del local, su clave): ficha entrada y salida y ve su horario
//   publicado y sus propios fichajes (derecho del trabajador, art. 34.9 ET).
//
// Fichaje: en un equipo vinculado al local, con la clave de la persona y la
// ubicación del navegador. La distancia se calcula ACÁ contra las coordenadas
// del local; la hora es la del servidor. Sin internet no se ficha.
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const mongoose = require("mongoose")
const { z } = require("zod")
const { rateLimit } = require("express-rate-limit")
const scheduleRouter = express.Router()

const Tenant = require("../models/TenantSchema")
const Branch = require("../models/BranchSchema")
const Employee = require("../models/EmployeeSchema")
const { ScheduleRule, ScheduleDay, Absence, SCHEDULE_ROLES, ABSENCE_TYPES, PERIODS, MAX_RULES_PER_BRANCH } = require("../models/ScheduleSchema")
const { TimeEntry, ClockRejection, RETENTION_MS } = require("../models/TimeEntrySchema")
const T = require("../utils/scheduleTime")
const { ownerGuards, ownerSign, validId } = require("../middleware/ownerGuard")
const { audit } = require("../middleware/requireSignature")
const { deviceAuth, requireStaff, deviceLimiter, checkEmployeePin } = require("./deviceRouter")
const { clientKey } = require("../middleware/rateLimitMiddleware")
const { objectId, badRequest, OBJECT_ID } = require("../utils/validators")
const { EMPLOYEE_PIN_REGEX } = require("../utils/signPin")

const MANAGER_ROLES = ["caja", "encargado", "admin"]
const MAX_CALENDAR_DAYS = 42      // la vista del mes completo (6 semanas)
const MAX_SUMMARY_DAYS = 93       // un trimestre
const MAX_MY_DAYS = 62
// Entrada olvidada: abierta hace más de 16 h y sin ninguna acción en un equipo en las últimas 4 h.
// No se cierra con 16 h: se cierra a la hora que propone el sistema (ver proposedOut) y el
// dueño la acepta o pone la hora que él decida desde "Horas trabajadas" → Corregir.
const STALE_OPEN_MS = 16 * 60 * 60 * 1000
const IDLE_BEFORE_CLOSE_MS = 4 * 60 * 60 * 1000
const MAX_ENTRY_MS = 24 * 60 * 60 * 1000
const REJECTION_TTL_MS = 400 * 24 * 60 * 60 * 1000

const limiter = (limit, windowMs) => rateLimit({
    windowMs, limit, standardHeaders: "draft-8", legacyHeaders: false, keyGenerator: clientKey,
    message: { code: "TOO_MANY_REQUESTS" },
})
// Un turno entero fichando en la misma tablet al empezar: holgado, la defensa fuerte es la clave (5 fallos → 423)
const clockLimiter = limiter(80, 15 * 60 * 1000)
const reportLimiter = limiter(40, 60 * 1000)

const bad = (res) => res.status(400).json({ code: "VALIDATION_ERROR" })
const fail = (res, where, error) => {
    console.error(`${where} 🔴`, error?.message)
    if (!res.headersSent) res.status(500).json({ code: "INTERNAL_ERROR" })
}
const oid = (v) => new mongoose.Types.ObjectId(String(v))
const sameId = (a, b) => String(a) === String(b)

// ═════════════════════════════════════════════════════════════════════════════
//  Configuración del restaurante
// ═════════════════════════════════════════════════════════════════════════════
const DEFAULTS = {
    enabled: false, managers: "admin", managerBranchIds: [], offShiftLock: true, earlyMin: 30,
    clock: { enabled: false, fixedOnly: false, radiusM: 100, maxAccuracyM: 100, graceMin: 5 },
    overtime: { enabled: false },
}
async function loadSettings(tenantId) {
    const t = await Tenant.findOne({ _id: tenantId, status: "active" }).select("scheduling").lean()
    const s = t?.scheduling || {}
    return {
        enabled: s.enabled === true,
        managers: s.managers === "admin_encargado" ? "admin_encargado" : "admin",
        managerBranchIds: (s.managerBranchIds || []).map(String),
        offShiftLock: s.offShiftLock !== false,
        earlyMin: Number.isInteger(s.earlyMin) ? s.earlyMin : DEFAULTS.earlyMin,
        clock: { ...DEFAULTS.clock, ...(s.clock || {}) },
        overtime: { enabled: s.overtime?.enabled === true },
        updatedAt: s.updatedAt || null,
    }
}
const settingsOut = (s) => ({
    enabled: s.enabled, managers: s.managers, managerBranchIds: s.managerBranchIds, offShiftLock: s.offShiftLock, earlyMin: s.earlyMin,
    clock: { enabled: s.clock.enabled === true, fixedOnly: s.clock.fixedOnly === true, radiusM: s.clock.radiusM, maxAccuracyM: s.clock.maxAccuracyM, graceMin: s.clock.graceMin },
    overtime: { enabled: s.overtime.enabled }, updatedAt: s.updatedAt,
})

// ═════════════════════════════════════════════════════════════════════════════
//  Datos del plan
// ═════════════════════════════════════════════════════════════════════════════
// Personal con horario en un local (activos). Para el resumen se suman también
// los que fueron dados de baja pero tienen fichajes en el período.
const branchStaff = (scope) => Employee.find({
    tenantId: scope.tenantId, active: true, role: { $in: SCHEDULE_ROLES }, branchIds: scope.branchId,
}).select("name role active contractMinutesWeek").sort({ role: 1, name: 1 }).limit(300).lean()

const empOut = (e) => ({ id: String(e._id), name: e.name, role: e.role, active: e.active !== false, contractMin: e.contractMinutesWeek ?? null })

async function loadPlan(scope, from, to, empIds) {
    const [rules, days, absences] = await Promise.all([
        ScheduleRule.find({ tenantId: scope.tenantId, branchId: scope.branchId }).limit(MAX_RULES_PER_BRANCH * 3).lean(),
        ScheduleDay.find({ tenantId: scope.tenantId, branchId: scope.branchId, date: { $gte: from, $lte: to }, ...(empIds ? { employeeId: { $in: empIds.map(oid) } } : {}) }).limit(20000).lean(),
        Absence.find({ tenantId: scope.tenantId, removedAt: null, from: { $lte: to }, to: { $gte: from }, ...(empIds ? { employeeId: { $in: empIds.map(oid) } } : {}) }).limit(5000).lean(),
    ])
    return { rules, days, absences }
}

// Índice de una persona: solo las reglas que la alcanzan (el resumen resuelve miles de días)
const personIndex = (index, emp) => ({ ...index, live: index.live.filter((r) => T.specificity(r.target || {}, emp) > 0) })

const ruleOut = (r) => ({
    id: String(r._id), name: r.name || "", kind: r.kind, period: r.period, from: r.from, to: r.to,
    target: { all: !!r.target?.all, roles: r.target?.roles || [], employeeIds: (r.target?.employeeIds || []).map(String) },
    days: (r.days || []).map((d) => ({ day: d.day, shifts: (d.shifts || []).map((s) => ({ start: s.start, end: s.end })) })),
    dirty: !!r.dirty, removed: !!r.removed, published: !!r.pub, updatedBy: r.updatedBy?.name || "", updatedAt: r.updatedAt,
})
const absenceOut = (a) => ({ id: String(a._id), employeeId: String(a.employeeId), type: a.type, from: a.from, to: a.to, note: a.note || "", by: a.createdBy?.name || "" })

// ═════════════════════════════════════════════════════════════════════════════
//  Calendario (quien gestiona): lo cargado, con borradores y avisos legales
// ═════════════════════════════════════════════════════════════════════════════
async function calendar(scope, from, to) {
    const today = T.todayIn(scope.tz)
    const staff = await branchStaff(scope)
    const plan = await loadPlan(scope, T.addDays(from, -1), to, null)
    const edit = T.buildIndex(plan, "edit")
    const pub = T.buildIndex(plan, "pub")
    const days = T.dayRange(from, to)
    const cells = {}
    for (const e of staff) {
        const emp = { id: String(e._id), role: e.role }
        const ei = personIndex(edit, emp)
        const pi = personIndex(pub, emp)
        const row = {}
        const spansForWarn = []
        for (const date of [T.addDays(from, -1), ...days]) {
            // Lo que ya pasó no cambia al publicar: se muestra lo publicado
            const cur = T.resolveDay(date < today ? pi : ei, emp, date)
            const was = T.resolveDay(pi, emp, date)
            const spans = cur.shifts.map((s) => T.shiftSpan(date, s, scope.tz))
            spansForWarn.push({ date, spans })
            if (date < from) continue
            row[date] = {
                shifts: cur.shifts.map((s) => ({ start: s.start, end: s.end })), min: spans.reduce((n, s) => n + s.min, 0),
                source: cur.source, ruleId: cur.ruleId || null, dayId: cur.dayId || null, absence: cur.absence || null, absenceId: cur.absenceId || null,
                changed: JSON.stringify(cur.shifts.map((s) => [s.start, s.end])) !== JSON.stringify(was.shifts.map((s) => [s.start, s.end])) || (cur.absence || null) !== (was.absence || null),
                warn: [],
            }
        }
        const warn = T.legalWarnings(spansForWarn, scope.tz)
        for (const [date, list] of warn) if (row[date]) row[date].warn = list
        cells[String(e._id)] = row
    }
    const visibleRules = plan.rules.filter((r) => !r.archived && !(r.removed && !r.dirty))
    const pending = plan.rules.filter((r) => r.dirty).length + plan.days.filter((d) => d.dirty && d.date >= today).length
    return {
        today, timezone: scope.tz, from, to, days, employees: staff.map(empOut), cells,
        rules: visibleRules.map(ruleOut).sort((a, b) => (a.kind === b.kind ? (a.from || "").localeCompare(b.from || "") : a.kind === "range" ? -1 : 1)),
        absences: plan.absences.filter((a) => staff.some((e) => sameId(e._id, a.employeeId))).map(absenceOut),
        pending,
    }
}

// ═════════════════════════════════════════════════════════════════════════════
//  Horas: planificado contra fichado
// ═════════════════════════════════════════════════════════════════════════════
// Fin del turno de esa jornada: el último tramo planificado que termina después de la entrada
function shiftEndFor(scope, index, emp, en) {
    const inAt = new Date(en.inAt).getTime()
    const spans = T.resolveDay(index, emp, en.workDate).shifts.map((s) => T.shiftSpan(en.workDate, s, scope.tz)).filter((s) => s.endAt > inAt)
    return spans.length ? Math.max(...spans.map((s) => s.endAt)) : null
}
// Hora que propone el sistema cuando no hay una salida confiable (olvido o salida lejos
// del local): la última acción que firmó en un equipo si fue DESPUÉS del fin de su turno
// (siguió trabajando y se olvidó), o el fin del turno si su última acción fue antes.
// Sin turno ni actividad: la misma hora de entrada (0 horas: no se inventan horas).
function proposedOut(scope, index, emp, en, cap) {
    const inAt = new Date(en.inAt).getTime()
    const end = shiftEndFor(scope, index, emp, en)
    const act = en.lastActivityAt ? new Date(en.lastActivityAt).getTime() : null
    const t = Math.max(end ?? 0, act ?? 0) || inAt
    return Math.min(Math.max(t, inAt), cap)
}

// Entrada abierta hace más de 16 h y sin actividad en las últimas 4 h: se olvidó la
// salida. Se cierra a la hora que propone el sistema y queda "se olvidó la salida"
// para que el dueño la acepte o ponga la hora que él decida (Corregir).
async function autoCloseStale(scope, entries, pubIndex, empRole) {
    const now = Date.now()
    for (const en of entries) {
        if (en.status !== "open" || now - new Date(en.inAt).getTime() < STALE_OPEN_MS) continue
        if (en.lastActivityAt && now - new Date(en.lastActivityAt).getTime() < IDLE_BEFORE_CLOSE_MS) continue
        const emp = { id: String(en.employeeId), role: empRole.get(String(en.employeeId)) || "camarero" }
        const outAt = new Date(proposedOut(scope, pubIndex, emp, en, now))
        const r = await TimeEntry.updateOne({ _id: en._id, status: "open" }, { $set: { outAt, status: "auto_closed", outSource: "auto" } })
        if (r.modifiedCount) { en.outAt = outAt; en.status = "auto_closed"; en.outSource = "auto" }
    }
}

const entryMinutes = (en, now) => {
    if (en.status === "voided") return 0
    const end = en.outAt ? new Date(en.outAt).getTime() : now
    return Math.max(0, Math.round((end - new Date(en.inAt).getTime()) / 60000))
}
const minsBetween = (a, b) => Math.max(0, Math.round((b - a) / 60000))
const decisionOut = (d) => (d ? { status: d.status, by: d.by?.name || "", role: d.by?.role || "", at: d.at, note: d.note || "" } : null)

// Un día de una persona. Todo en minutos exactos (40 h 59 min son 2459 min, no 40 h).
//   workedMin      lo fichado de verdad (el registro legal, nunca se recorta)
//   computableMin  lo fichado menos lo que el dueño rechazó (lo pendiente cuenta)
//   reviews        partes para revisar: entrada antes de hora, extra después del turno o en
//                  día libre, salida lejos del local, salida olvidada
function dayReport(scope, emp, date, index, entries, graceMin, now, rejections) {
    const plan = T.resolveDay(index, emp, date)
    const spans = plan.shifts.map((s) => T.shiftSpan(date, s, scope.tz)).sort((a, b) => a.startAt - b.startAt)
    const plannedMin = spans.reduce((n, s) => n + s.min, 0)
    const plannedDueMin = spans.filter((s) => s.endAt <= now).reduce((n, s) => n + s.min, 0)
    const list = entries.filter((e) => e.status !== "voided").sort((a, b) => new Date(a.inAt) - new Date(b.inAt))
    const workedMin = list.reduce((n, e) => n + entryMinutes(e, now), 0)
    const grace = graceMin * 60000
    const reviews = []
    const review = (kind, en, min, extra = {}) => reviews.push({
        kind, entryId: String(en._id), min, decision: decisionOut(en.decisions?.[kind]),
        status: en.decisions?.[kind]?.status || "pending", ...extra,
    })
    // Fin "confiable" de una jornada: si fichó lejos del local, lo que propone el sistema
    const trustedEnd = (en) => (en.outOutside && en.systemOutAt ? new Date(en.systemOutAt).getTime() : en.outAt ? new Date(en.outAt).getTime() : now)

    let lateMin = 0
    let earlyLeaveMin = 0
    let arrivedEarlyMin = 0
    if (spans.length && list.length) {
        const first = list[0]
        const diff = new Date(first.inAt).getTime() - spans[0].startAt
        if (diff > grace) lateMin = Math.round(diff / 60000)
        if (-diff > grace) { arrivedEarlyMin = Math.round(-diff / 60000); review("early", first, arrivedEarlyMin) }
        const last = list[list.length - 1]
        const lastEnd = spans[spans.length - 1].endAt
        const end = trustedEnd(last)
        if (end - lastEnd > grace) review("extra", last, minsBetween(lastEnd, end), { open: last.status === "open" })
        if (last.outAt && last.status === "closed" && !last.outOutside && lastEnd <= now) {
            const early = lastEnd - new Date(last.outAt).getTime()
            if (early > grace) earlyLeaveMin = Math.round(early / 60000)
        }
    } else if (!spans.length) {
        // Día sin turno (o con ausencia): todo lo trabajado es extra para revisar
        for (const en of list) review("extra", en, minsBetween(new Date(en.inAt).getTime(), trustedEnd(en)), { noShift: true, open: en.status === "open" })
    }
    for (const en of list) {
        if (en.outOutside && en.outAt) review("outside", en, minsBetween(trustedEnd(en), new Date(en.outAt).getTime()), { proposedOut: en.systemOutAt, realOut: en.outAt, distanceM: en.outGeo?.distanceM ?? null })
        if (en.status === "auto_closed") review("forgot", en, 0, { proposedOut: en.outAt, lastActivityAt: en.lastActivityAt || null })
    }
    const rejectedMin = reviews.filter((r) => r.status === "rejected").reduce((n, r) => n + r.min, 0)
    const computableMin = Math.max(0, workedMin - rejectedMin)

    let status
    if (plan.absence && !list.length) status = "ausencia"
    else if (list.some((e) => e.status === "auto_closed")) status = "sin_salida"
    else if (list.some((e) => e.status === "open")) status = "trabajando"
    else if (plannedMin > 0 && !list.length) status = spans[0].startAt + grace < now ? "falta" : "pendiente"
    else if (plannedMin === 0 && list.length) status = "extra"
    else if (plannedMin === 0) status = "libre"
    else status = lateMin ? "tarde" : "ok"
    return {
        date, planned: spans.map((s) => ({ start: s.start, end: s.end, min: s.min })), plannedMin, plannedDueMin,
        absence: plan.absence || null,
        entries: entries.map((e) => ({
            id: String(e._id), in: e.inAt, out: e.outAt, min: entryMinutes(e, now), status: e.status, source: e.source,
            corrected: (e.corrections || []).length > 0, voidReason: e.voidReason || null,
            inDistanceM: e.inGeo?.distanceM ?? null, outDistanceM: e.outGeo?.distanceM ?? null,
            outOutside: !!e.outOutside, systemOut: e.systemOutAt || null, lastActivityAt: e.lastActivityAt || null,
        })),
        workedMin, computableMin, lateMin, earlyMin: earlyLeaveMin, arrivedEarlyMin, status, rejections: rejections || 0, reviews,
    }
}

// Horas de contrato que corresponden al período, prorrateadas por día corrido
// (40 h por semana = 40/7 h por día). Los días de ausencia descuentan su parte.
// Solo cuenta hasta hoy: un mes a la mitad no debe "faltar" lo que todavía no pasó.
function contractDue(weeklyMin, rows, today) {
    if (!weeklyMin) return null
    const due = rows.filter((r) => r.date <= today)
    const days = due.length - due.filter((r) => r.absence).length
    return Math.round((weeklyMin / 7) * Math.max(0, days))
}

// Resumen de un local en un rango.
//   withMoney  faltante y extra (solo el dueño, con horas extra activadas)
//   forStaff   lo que ve el propio empleado: su registro, sin revisiones ni cálculos de pago
async function summary(scope, from, to, settings, { employeeId = null, withMoney = false, forStaff = false } = {}) {
    const now = Date.now()
    const today = T.todayIn(scope.tz)
    const entryFilter = { tenantId: scope.tenantId, branchId: scope.branchId, workDate: { $gte: from, $lte: to }, ...(employeeId ? { employeeId: oid(employeeId) } : {}) }
    const [staffAll, entries, rejections] = await Promise.all([
        employeeId ? Employee.find({ _id: employeeId, tenantId: scope.tenantId }).select("name role active contractMinutesWeek").lean() : branchStaff(scope),
        TimeEntry.find(entryFilter).sort({ inAt: 1 }).limit(30000).lean(),
        employeeId ? Promise.resolve([]) : ClockRejection.find({ tenantId: scope.tenantId, branchId: scope.branchId, workDate: { $gte: from, $lte: to } }).select("employeeId workDate").limit(5000).lean(),
    ])
    // Dados de baja con fichajes en el período: también entran (su registro se conserva)
    const known = new Set(staffAll.map((e) => String(e._id)))
    const missing = [...new Set(entries.map((e) => String(e.employeeId)).filter((id) => !known.has(id)))]
    const extra = missing.length ? await Employee.find({ _id: { $in: missing.map(oid) }, tenantId: scope.tenantId }).select("name role active contractMinutesWeek").lean() : []
    const staff = [...staffAll, ...extra]

    const plan = await loadPlan(scope, from, to, employeeId ? [employeeId] : null)
    const pub = T.buildIndex(plan, "pub")
    await autoCloseStale(scope, entries, pub, new Map(staff.map((e) => [String(e._id), e.role])))

    const byEmpDay = new Map()
    for (const en of entries) {
        const k = `${en.employeeId}|${en.workDate}`
        byEmpDay.set(k, [...(byEmpDay.get(k) || []), en])
    }
    const rejByEmpDay = new Map()
    for (const r of rejections) { const k = `${r.employeeId}|${r.workDate}`; rejByEmpDay.set(k, (rejByEmpDay.get(k) || 0) + 1) }

    const grace = settings.clock.graceMin
    const days = T.dayRange(from, to)
    const people = staff.map((e) => {
        const emp = { id: String(e._id), role: e.role }
        const pi = personIndex(pub, emp)
        const rows = days.map((d) => dayReport(scope, emp, d, pi, byEmpDay.get(`${emp.id}|${d}`) || [], grace, now, rejByEmpDay.get(`${emp.id}|${d}`)))
        const sum = (f) => rows.reduce((n, r) => n + f(r), 0)
        const plannedDueMin = sum((r) => r.plannedDueMin)
        const workedMin = sum((r) => r.workedMin)
        const computableMin = sum((r) => r.computableMin)
        const allReviews = rows.flatMap((r) => r.reviews)
        const totals = {
            plannedMin: sum((r) => r.plannedMin), plannedDueMin, workedMin,
            faltas: rows.filter((r) => r.status === "falta").length,
            tardanzas: rows.filter((r) => r.lateMin > 0).length, lateMin: sum((r) => r.lateMin),
            salidasAntes: rows.filter((r) => r.earlyMin > 0).length,
            entradasAntes: rows.filter((r) => r.arrivedEarlyMin > 0).length,
            ausencias: rows.filter((r) => r.status === "ausencia").length,
            sinSalida: rows.filter((r) => r.status === "sin_salida").length,
            diasExtra: rows.filter((r) => r.status === "extra").length,
        }
        if (forStaff) {
            return { ...empOut(e), totals, days: rows.map(({ reviews, computableMin: _c, rejections: _r, ...d }) => ({ ...d, entries: d.entries.map(({ systemOut, lastActivityAt, ...en }) => en) })) }
        }
        Object.assign(totals, {
            computableMin, rechazos: sum((r) => r.rejections),
            pendingReviews: allReviews.filter((r) => r.status === "pending" || r.status === "authorized").length,
            pendingMin: allReviews.filter((r) => r.status === "pending" || r.status === "authorized").reduce((n, r) => n + r.min, 0),
            rejectedMin: workedMin - computableMin,
        })
        if (withMoney) {
            // Extra = computable menos lo que le toca por contrato (o lo planificado si no tiene contrato cargado)
            const contract = contractDue(e.contractMinutesWeek, rows, today)
            const base = contract ?? plannedDueMin
            Object.assign(totals, {
                contractMin: e.contractMinutesWeek ?? null, contractDueMin: contract, baseMin: base, baseFrom: contract === null ? "planificado" : "contrato",
                extraMin: Math.max(0, computableMin - base), shortMin: Math.max(0, base - computableMin),
            })
        }
        return { ...empOut(e), totals, days: rows }
    }).filter((p) => p.active || p.days.some((d) => d.entries.length))
    return { today, timezone: scope.tz, from, to, graceMin: grace, withMoney, employees: people }
}

// ═════════════════════════════════════════════════════════════════════════════
//  Acceso al equipo fuera del turno
// ═════════════════════════════════════════════════════════════════════════════
// Caja, Sala, Cocina y Barra entran al equipo desde earlyMin antes de su turno
// hasta el fin del turno (más la tolerancia), o en cualquier momento si tienen
// la entrada fichada (un día de mucho trabajo siguen sin cortes). Fuera de eso,
// solo ven su horario y fichan. Encargado y dueño no tienen esta traba.
// El resultado se guarda 1 minuto por persona (se consulta en cada pedido).
const GATED_ROLES = ["caja", "camarero", "cocina", "barra"]
const accessCache = new Map()
const clearAccess = (employeeId) => { for (const k of accessCache.keys()) if (k.startsWith(`${employeeId}|`)) accessCache.delete(k) }

async function shiftAccess({ tenantId, branchId, tz }, emp) {
    const id = String(emp._id || emp.id)
    if (!GATED_ROLES.includes(emp.role)) return { ok: true }
    const key = `${id}|${branchId}`
    const hit = accessCache.get(key)
    if (hit && hit.until > Date.now()) return hit.res
    const settings = await loadSettings(tenantId)
    let res = { ok: true }
    if (settings.enabled && settings.offShiftLock) {
        const open = settings.clock.enabled ? await TimeEntry.findOne({ tenantId, employeeId: id, status: "open" }).select("_id").lean() : null
        if (open) res = { ok: true, clockedIn: true }
        else {
            const now = Date.now()
            const today = T.ymdIn(tz, now)
            const scope = { tenantId, branchId: String(branchId), tz }
            const plan = await loadPlan(scope, T.addDays(today, -1), T.addDays(today, 1), [id])
            const idx = personIndex(T.buildIndex(plan, "pub"), { id, role: emp.role })
            const early = settings.earlyMin * 60000
            const grace = settings.clock.graceMin * 60000
            let inside = false
            let next = null
            for (const d of [T.addDays(today, -1), today, T.addDays(today, 1)]) {
                for (const s of T.resolveDay(idx, { id, role: emp.role }, d).shifts) {
                    const sp = T.shiftSpan(d, s, tz)
                    if (now >= sp.startAt - early && now <= sp.endAt + grace) inside = true
                    if (sp.startAt - early > now && (!next || sp.startAt < next.at)) next = { at: sp.startAt, date: d, start: sp.start, end: sp.end, opensAt: new Date(sp.startAt - early) }
                }
            }
            res = inside ? { ok: true } : { ok: false, next: next ? { date: next.date, start: next.start, end: next.end, opensAt: next.opensAt } : null, earlyMin: settings.earlyMin }
        }
    }
    if (accessCache.size > 5000) accessCache.clear()
    accessCache.set(key, { until: Date.now() + 60_000, res })
    return res
}

// ═════════════════════════════════════════════════════════════════════════════
//  Validación de lo que se carga
// ═════════════════════════════════════════════════════════════════════════════
const hhmm = z.string().regex(T.HHMM)
const ymd = z.string().refine(T.isYmd, "Fecha inválida")
const shiftIn = z.strictObject({ start: hhmm, end: hhmm })
const shiftsIn = z.array(shiftIn).max(3).refine((v) => !T.shiftsProblem(v), "Turnos inválidos o superpuestos")
const pinIn = z.string().regex(EMPLOYEE_PIN_REGEX)

// El turno nocturno de un día no puede pisar el primero del día siguiente (en la plantilla semanal)
function weekOverlaps(days) {
    const spansOf = (d) => (days.find((x) => x.day === d)?.shifts || []).map((s) => {
        const a = T.toMin(s.start)
        let b = T.toMin(s.end)
        if (b <= a) b += 1440
        return [a, b]
    })
    for (let d = 0; d < 7; d++) {
        const next = spansOf((d + 1) % 7).map(([a, b]) => [a + 1440, b + 1440])
        if (spansOf(d).some(([a, b]) => next.some(([c, e]) => a < e && c < b))) return true
    }
    return false
}

const ruleIn = z.strictObject({
    name: z.string().trim().max(60).refine((v) => !/[\u0000-\u001F\u007F]/.test(v), "Caracteres inválidos").optional(),
    kind: z.enum(["fixed", "range"]),
    period: z.enum(PERIODS).optional(),
    from: ymd.nullable().optional(),
    to: ymd.nullable().optional(),
    target: z.strictObject({
        all: z.boolean().optional(),
        roles: z.array(z.enum(SCHEDULE_ROLES)).max(SCHEDULE_ROLES.length).optional(),
        employeeIds: z.array(objectId).max(200).optional(),
    }),
    days: z.array(z.strictObject({ day: z.number().int().min(0).max(6), shifts: shiftsIn })).max(7),
})
    .refine((r) => new Set(r.days.map((d) => d.day)).size === r.days.length, "Día repetido")
    .refine((r) => !weekOverlaps(r.days), "Un turno nocturno pisa el del día siguiente")
    .refine((r) => r.target.all || (r.target.roles || []).length || (r.target.employeeIds || []).length, "Elegí a quién aplica")
    .refine((r) => r.kind !== "range" || (r.from && r.to), "El rango necesita desde y hasta")
    .refine((r) => !r.from || !r.to || r.from <= r.to, "Desde es posterior a hasta")
    .refine((r) => !r.from || !r.to || T.daysBetween(r.from, r.to) <= 366, "Rango de más de un año")

const daysIn = z.strictObject({
    employeeIds: z.array(objectId).min(1).max(50),
    dates: z.array(ymd).min(1).max(62),
    shifts: shiftsIn,
    note: z.string().trim().max(120).refine((v) => !/[\u0000-\u001F\u007F]/.test(v)).optional(),
})
const daysRemoveIn = z.strictObject({ employeeIds: z.array(objectId).min(1).max(50), dates: z.array(ymd).min(1).max(62) })
const absenceIn = z.strictObject({
    employeeId: objectId, type: z.enum(ABSENCE_TYPES), from: ymd, to: ymd,
    note: z.string().trim().max(160).refine((v) => !/[\u0000-\u001F\u007F]/.test(v)).optional(),
}).refine((a) => a.from <= a.to && T.daysBetween(a.from, a.to) <= 366, "Fechas inválidas")
const copyWeekIn = z.strictObject({ fromMonday: ymd, toMonday: ymd })
    .refine((v) => T.weekday(v.fromMonday) === 1 && T.weekday(v.toMonday) === 1 && v.fromMonday !== v.toMonday, "Las semanas empiezan el lunes")

// Personas de la lista que trabajan en el local (si falta alguna → null)
async function staffOfBranch(scope, ids) {
    const unique = [...new Set(ids.map(String))]
    if (!unique.length) return []
    const found = await Employee.find({ _id: { $in: unique.map(oid) }, tenantId: scope.tenantId, active: true, role: { $in: SCHEDULE_ROLES }, branchIds: scope.branchId })
        .select("_id role").lean()
    return found.length === unique.length ? found : null
}

// Lo que quien gestiona desde un equipo no puede tocar: el pasado (cambiaría las
// horas ya trabajadas, las faltas y las llegadas tarde de otros). El dueño sí.
const pastLocked = (scope, date) => !scope.isOwner && date < T.todayIn(scope.tz)

// ═════════════════════════════════════════════════════════════════════════════
//  Acciones (las usan el panel del dueño y el equipo del local)
// ═════════════════════════════════════════════════════════════════════════════
async function createRule(scope, data) {
    if ((data.target.employeeIds || []).length && !(await staffOfBranch(scope, data.target.employeeIds))) return { status: 400, body: { code: "INVALID_EMPLOYEES" } }
    if (data.kind === "range" && pastLocked(scope, data.to)) return { status: 409, body: { code: "PAST_LOCKED" } }
    const count = await ScheduleRule.countDocuments({ tenantId: scope.tenantId, branchId: scope.branchId, archived: false })
    if (count >= MAX_RULES_PER_BRANCH) return { status: 409, body: { code: "RULE_LIMIT", max: MAX_RULES_PER_BRANCH } }
    const doc = await ScheduleRule.create({
        tenantId: scope.tenantId, branchId: scope.branchId, name: data.name || "", kind: data.kind,
        period: data.kind === "range" ? (data.period || "custom") : "custom",
        from: data.from || null, to: data.to || null,
        target: { all: !!data.target.all, roles: data.target.roles || [], employeeIds: (data.target.employeeIds || []).map(oid) },
        days: data.days, dirty: true, createdBy: scope.actor, updatedBy: scope.actor,
    })
    return { status: 201, body: { rule: ruleOut(doc.toObject()) } }
}

async function updateRule(scope, ruleId, data) {
    if ((data.target.employeeIds || []).length && !(await staffOfBranch(scope, data.target.employeeIds))) return { status: 400, body: { code: "INVALID_EMPLOYEES" } }
    if (data.kind === "range" && pastLocked(scope, data.to)) return { status: 409, body: { code: "PAST_LOCKED" } }
    const doc = await ScheduleRule.findOneAndUpdate(
        { _id: ruleId, tenantId: scope.tenantId, branchId: scope.branchId, archived: false, removed: false },
        { $set: {
            name: data.name || "", kind: data.kind, period: data.kind === "range" ? (data.period || "custom") : "custom",
            from: data.from || null, to: data.to || null,
            target: { all: !!data.target.all, roles: data.target.roles || [], employeeIds: (data.target.employeeIds || []).map(oid) },
            days: data.days, dirty: true, updatedBy: scope.actor,
        } },
        { returnDocument: "after", runValidators: true }
    ).lean()
    if (!doc) return { status: 404, body: { code: "NOT_FOUND" } }
    return { status: 200, body: { rule: ruleOut(doc) } }
}

async function removeRule(scope, ruleId) {
    const doc = await ScheduleRule.findOne({ _id: ruleId, tenantId: scope.tenantId, branchId: scope.branchId, archived: false, removed: false }).lean()
    if (!doc) return { status: 404, body: { code: "NOT_FOUND" } }
    // Nunca publicada: se borra. Publicada: queda marcada hasta "Publicar".
    if (!doc.pub) await ScheduleRule.deleteOne({ _id: doc._id, pub: null })
    else await ScheduleRule.updateOne({ _id: doc._id }, { $set: { removed: true, dirty: true, updatedBy: scope.actor } })
    return { status: 200, body: { ok: true } }
}

async function setDays(scope, data) {
    if (!(await staffOfBranch(scope, data.employeeIds))) return { status: 400, body: { code: "INVALID_EMPLOYEES" } }
    if (data.dates.some((d) => pastLocked(scope, d))) return { status: 409, body: { code: "PAST_LOCKED" } }
    const today = T.todayIn(scope.tz)
    const shifts = data.shifts.map((s) => ({ start: s.start, end: s.end }))
    const ops = []
    for (const employeeId of data.employeeIds) for (const date of [...new Set(data.dates)]) {
        // El pasado (solo el dueño) vale al instante: publicar no lo cambiaría
        const past = date < today
        ops.push({ updateOne: {
            filter: { tenantId: scope.tenantId, branchId: scope.branchId, employeeId: oid(employeeId), date },
            update: { $set: { shifts, note: data.note || "", removed: false, dirty: !past, updatedBy: scope.actor, ...(past ? { pub: { shifts } } : {}) } },
            upsert: true,
        } })
    }
    await ScheduleDay.bulkWrite(ops, { ordered: false })
    return { status: 200, body: { ok: true, count: ops.length } }
}

async function removeDays(scope, data) {
    if (data.dates.some((d) => pastLocked(scope, d))) return { status: 409, body: { code: "PAST_LOCKED" } }
    const today = T.todayIn(scope.tz)
    const filter = { tenantId: scope.tenantId, branchId: scope.branchId, employeeId: { $in: data.employeeIds.map(oid) }, date: { $in: data.dates } }
    // Sin publicar o en el pasado: se borran. Futuras publicadas: quedan marcadas hasta publicar.
    await ScheduleDay.deleteMany({ ...filter, $or: [{ pub: null }, { date: { $lt: today } }] })
    await ScheduleDay.updateMany({ ...filter, pub: { $ne: null }, date: { $gte: today } }, { $set: { removed: true, dirty: true, updatedBy: scope.actor } })
    return { status: 200, body: { ok: true } }
}

async function createAbsence(scope, data) {
    if (!(await staffOfBranch(scope, [data.employeeId]))) return { status: 400, body: { code: "INVALID_EMPLOYEES" } }
    if (pastLocked(scope, data.from)) return { status: 409, body: { code: "PAST_LOCKED" } }
    const clash = await Absence.findOne({ tenantId: scope.tenantId, employeeId: data.employeeId, removedAt: null, from: { $lte: data.to }, to: { $gte: data.from } }).select("_id").lean()
    if (clash) return { status: 409, body: { code: "ABSENCE_OVERLAP" } }
    const doc = await Absence.create({ tenantId: scope.tenantId, employeeId: data.employeeId, type: data.type, from: data.from, to: data.to, note: data.note || "", createdBy: scope.actor })
    return { status: 201, body: { absence: absenceOut(doc.toObject()) } }
}

async function removeAbsence(scope, absenceId) {
    const a = await Absence.findOne({ _id: absenceId, tenantId: scope.tenantId, removedAt: null }).lean()
    if (!a || !(await staffOfBranch(scope, [a.employeeId]))) return { status: 404, body: { code: "NOT_FOUND" } }
    if (pastLocked(scope, a.from)) return { status: 409, body: { code: "PAST_LOCKED" } }
    await Absence.updateOne({ _id: a._id, removedAt: null }, { $set: { removedAt: new Date(), removedBy: scope.actor } })
    return { status: 200, body: { ok: true } }
}

// ── Publicar ─────────────────────────────────────────────────────────────────
// Lo publicado nunca cambia el pasado: si una regla vigente se edita o se borra,
// la versión vieja queda cerrada hasta ayer (archivada) y la nueva vale desde hoy.
const ruleData = (r) => ({ kind: r.kind, period: r.period, from: r.from, to: r.to, target: r.target, days: r.days })
async function publish(scope) {
    const today = T.todayIn(scope.tz)
    const yesterday = T.addDays(today, -1)
    const now = new Date()
    const rules = await ScheduleRule.find({ tenantId: scope.tenantId, branchId: scope.branchId, dirty: true, archived: false }).lean()
    let changed = 0
    for (const r of rules) {
        const guard = { _id: r._id, updatedAt: r.updatedAt, dirty: true } // si alguien la editó mientras tanto, queda para el próximo
        const old = r.pub
        // La versión vieja ya estuvo vigente antes de hoy: se conserva cerrada hasta ayer
        if (old && (!old.from || old.from <= yesterday)) {
            await ScheduleRule.create({
                tenantId: r.tenantId, branchId: r.branchId, name: r.name, kind: old.kind, period: old.period,
                from: old.from, to: old.to && old.to < yesterday ? old.to : yesterday, target: old.target, days: old.days,
                pub: { ...old, to: old.to && old.to < yesterday ? old.to : yesterday }, dirty: false, archived: true,
                publishedAt: r.publishedAt || now, createdBy: r.createdBy, updatedBy: scope.actor,
            })
        }
        if (r.removed || (r.to && r.to < today)) {
            // Borrada, o un rango que ya terminó (no se puede cambiar el pasado): sale de la lista
            await ScheduleRule.deleteOne(guard)
            changed++
            continue
        }
        // Nada publicado vale para atrás (si no, aparecerían faltas de antes de usar el sistema)
        const from = !r.from || r.from < today ? today : r.from
        const next = { ...ruleData(r), from }
        const u = await ScheduleRule.updateOne(guard, { $set: { from, pub: next, dirty: false, publishedAt: now, updatedBy: scope.actor } })
        if (u.modifiedCount) changed++
    }
    const days = await ScheduleDay.find({ tenantId: scope.tenantId, branchId: scope.branchId, dirty: true, date: { $gte: today } }).lean()
    for (const d of days) {
        const guard = { _id: d._id, updatedAt: d.updatedAt, dirty: true }
        if (d.removed) await ScheduleDay.deleteOne(guard)
        else await ScheduleDay.updateOne(guard, { $set: { pub: { shifts: d.shifts }, dirty: false } })
        changed++
    }
    return { status: 200, body: { ok: true, changed } }
}

// Descartar: todo vuelve a lo publicado
async function discard(scope) {
    const today = T.todayIn(scope.tz)
    const rules = await ScheduleRule.find({ tenantId: scope.tenantId, branchId: scope.branchId, dirty: true, archived: false }).lean()
    for (const r of rules) {
        if (!r.pub) await ScheduleRule.deleteOne({ _id: r._id })
        else await ScheduleRule.updateOne({ _id: r._id }, { $set: { ...ruleData(r.pub), removed: false, dirty: false } })
    }
    await ScheduleDay.deleteMany({ tenantId: scope.tenantId, branchId: scope.branchId, dirty: true, pub: null, date: { $gte: today } })
    const days = await ScheduleDay.find({ tenantId: scope.tenantId, branchId: scope.branchId, dirty: true, date: { $gte: today } }).lean()
    for (const d of days) await ScheduleDay.updateOne({ _id: d._id }, { $set: { shifts: d.pub.shifts, removed: false, dirty: false } })
    return { status: 200, body: { ok: true } }
}

// Copiar una semana a otra (como excepciones de cada día; los días libres también se copian)
async function copyWeek(scope, { fromMonday, toMonday }) {
    const today = T.todayIn(scope.tz)
    const staff = await branchStaff(scope)
    const plan = await loadPlan(scope, fromMonday, T.addDays(fromMonday, 6), null)
    const edit = T.buildIndex(plan, "edit")
    const ops = []
    for (const e of staff) {
        const emp = { id: String(e._id), role: e.role }
        for (let i = 0; i < 7; i++) {
            const date = T.addDays(toMonday, i)
            if (date < today) continue // el pasado no se toca
            const src = T.resolveDay(edit, emp, T.addDays(fromMonday, i))
            if (src.absence) continue // una ausencia no se copia como día libre
            ops.push({ updateOne: {
                filter: { tenantId: scope.tenantId, branchId: scope.branchId, employeeId: e._id, date },
                update: { $set: { shifts: src.shifts.map((s) => ({ start: s.start, end: s.end })), note: "", removed: false, dirty: true, updatedBy: scope.actor } },
                upsert: true,
            } })
        }
    }
    if (ops.length) await ScheduleDay.bulkWrite(ops, { ordered: false })
    return { status: 200, body: { ok: true, count: ops.length } }
}

// Quién vino hoy (vista de quien gestiona: entradas y salidas, sin horas extra)
async function attendance(scope, settings, date) {
    const r = await summary(scope, date, date, settings)
    return {
        today: r.today, timezone: r.timezone, date, graceMin: r.graceMin,
        employees: r.employees.map((p) => ({ id: p.id, name: p.name, role: p.role, day: p.days[0] })).filter((p) => p.day.plannedMin > 0 || p.day.entries.length || p.day.absence),
    }
}

// Rango pedido por query: válido, ordenado y con tope de días
function rangeOf(req, max) {
    const { from, to } = req.query
    if (!T.isYmd(from) || !T.isYmd(to) || from > to || T.daysBetween(from, to) + 1 > max) return null
    return { from, to }
}
const send = (res, r) => res.status(r.status).json(r.body)

// ═════════════════════════════════════════════════════════════════════════════
//  Panel del dueño
// ═════════════════════════════════════════════════════════════════════════════
const settingsIn = z.strictObject({
    enabled: z.boolean(),
    managers: z.enum(["admin", "admin_encargado"]),
    managerBranchIds: z.array(objectId).max(20),
    offShiftLock: z.boolean(),
    earlyMin: z.number().int().min(0).max(120),
    clock: z.strictObject({
        enabled: z.boolean(),
        fixedOnly: z.boolean(),
        radiusM: z.number().int().min(30).max(1000),
        maxAccuracyM: z.number().int().min(10).max(500),
        graceMin: z.number().int().min(0).max(60),
    }),
    overtime: z.strictObject({ enabled: z.boolean() }),
})
const locationIn = z.strictObject({
    lat: z.number().min(-90).max(90), lng: z.number().min(-180).max(180), accuracy: z.number().min(0).max(100000),
})

const ownerScope = (req, branch) => ({
    tenantId: req.tenant.tenantId, branchId: String(branch._id), tz: branch.timezone,
    actor: { id: req.owner.empId, name: req.owner.name, role: "admin" }, isOwner: true,
})
// Local del dueño (de su restaurante y activo) → req.branchDoc
const ownerBranch = async (req, res, next) => {
    try {
        const branch = await Branch.findOne({ _id: req.params.branchId, tenantId: req.tenant.tenantId, status: "active" }).select("name timezone location").lean()
        if (!branch) return res.status(404).json({ code: "NOT_FOUND" })
        req.branchDoc = branch
        next()
    } catch (error) { return fail(res, "ownerBranch", error) }
}
const ownerEnabled = async (req, res, next) => {
    try {
        req.sched = await loadSettings(req.tenant.tenantId)
        if (!req.sched.enabled) return res.status(409).json({ code: "SCHEDULING_DISABLED" })
        next()
    } catch (error) { return fail(res, "ownerEnabled", error) }
}
const ownerB = [...ownerGuards, validId("branchId"), ownerBranch]

scheduleRouter.get("/admin/schedule/settings", ...ownerGuards, async (req, res) => {
    try {
        const [settings, branches] = await Promise.all([
            loadSettings(req.tenant.tenantId),
            Branch.find({ tenantId: req.tenant.tenantId, status: "active" }).select("name timezone location").sort({ name: 1 }).lean(),
        ])
        return res.status(200).json({
            settings: settingsOut(settings),
            branches: branches.map((b) => ({ id: String(b._id), name: b.name, timezone: b.timezone, hasLocation: !!b.location?.coordinates, today: T.todayIn(b.timezone) })),
        })
    } catch (error) { return fail(res, "Schedule settings", error) }
})

scheduleRouter.put("/admin/schedule/settings", ...ownerGuards, ownerSign("horarios"), async (req, res) => {
    const parsed = settingsIn.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const s = parsed.data
    try {
        const ids = [...new Set(s.managerBranchIds)]
        if (ids.length) {
            const n = await Branch.countDocuments({ _id: { $in: ids.map(oid) }, tenantId: req.tenant.tenantId, status: "active" })
            if (n !== ids.length) return res.status(400).json({ code: "INVALID_BRANCHES" })
        }
        const next = {
            enabled: s.enabled, managers: s.managers, managerBranchIds: s.managers === "admin_encargado" ? ids.map(oid) : [],
            offShiftLock: s.offShiftLock, earlyMin: s.earlyMin,
            clock: s.clock, overtime: s.overtime, updatedAt: new Date(),
        }
        await Tenant.updateOne({ _id: req.tenant.tenantId }, { $set: { scheduling: next } }, { runValidators: true })
        accessCache.clear()
        await audit(req, "horarios", "ok", `módulo ${s.enabled ? "sí" : "no"} · traba fuera de turno ${s.offShiftLock ? `sí (${s.earlyMin} min antes)` : "no"} · gestiona ${s.managers} (${next.managerBranchIds.length} locales) · fichaje ${s.clock.enabled ? `sí ${s.clock.radiusM} m ±${s.clock.maxAccuracyM} m${s.clock.fixedOnly ? " solo equipos del local" : ""}` : "no"} · extras ${s.overtime.enabled ? "sí" : "no"}`)
        return res.status(200).json({ settings: settingsOut(await loadSettings(req.tenant.tenantId)) })
    } catch (error) { return fail(res, "Schedule settings save", error) }
})

// Ubicación del local: el dueño la guarda parado en el local, con su teléfono (sin API de mapas)
scheduleRouter.post("/admin/schedule/:branchId/location", ...ownerB, ownerSign("horarios"), async (req, res) => {
    const parsed = locationIn.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const { lat, lng, accuracy } = parsed.data
    if (accuracy > 100) return res.status(422).json({ code: "LOCATION_INACCURATE", accuracyM: Math.round(accuracy), maxM: 100 })
    try {
        await Branch.updateOne({ _id: req.branchDoc._id, tenantId: req.tenant.tenantId }, { $set: { location: { type: "Point", coordinates: [lng, lat] } } }, { runValidators: true })
        await audit(req, "horarios", "ok", `ubicación del local ${req.branchDoc.name} (±${Math.round(accuracy)} m)`)
        return res.status(200).json({ ok: true, accuracyM: Math.round(accuracy) })
    } catch (error) { return fail(res, "Schedule location", error) }
})

scheduleRouter.get("/admin/schedule/:branchId/calendar", ...ownerB, ownerEnabled, async (req, res) => {
    const r = rangeOf(req, MAX_CALENDAR_DAYS)
    if (!r) return bad(res)
    try { return res.status(200).json(await calendar(ownerScope(req, req.branchDoc), r.from, r.to)) } catch (error) { return fail(res, "Admin calendar", error) }
})

scheduleRouter.get("/admin/schedule/:branchId/summary", reportLimiter, ...ownerB, ownerEnabled, async (req, res) => {
    const r = rangeOf(req, MAX_SUMMARY_DAYS)
    if (!r) return bad(res)
    try {
        return res.status(200).json(await summary(ownerScope(req, req.branchDoc), r.from, r.to, req.sched, { withMoney: req.sched.overtime.enabled }))
    } catch (error) { return fail(res, "Admin summary", error) }
})

// ── Descarga (CSV para la gestoría o una inspección) ─────────────────────────
// Celdas que empiezan con = + - @ se escapan: si no, Excel las ejecuta como fórmula (inyección CSV)
const csvCell = (v) => {
    let s = String(v ?? "")
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`
    return /[";\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
}
const hm = (min) => `${Math.floor(min / 60)}:${String(min % 60).padStart(2, "0")}`
const STATUS_TEXT = { ok: "Cumplió", tarde: "Llegó tarde", falta: "Faltó", ausencia: "Ausencia", libre: "Libre", extra: "Trabajó en día libre", sin_salida: "Sin salida", trabajando: "Trabajando", pendiente: "Pendiente" }

scheduleRouter.get("/admin/schedule/:branchId/summary.csv", reportLimiter, ...ownerB, ownerEnabled, async (req, res) => {
    const r = rangeOf(req, MAX_SUMMARY_DAYS)
    if (!r) return bad(res)
    try {
        const scope = ownerScope(req, req.branchDoc)
        const data = await summary(scope, r.from, r.to, req.sched, { withMoney: req.sched.overtime.enabled })
        const time = (iso) => (iso ? T.hhmmIn(scope.tz, new Date(iso).getTime()) : "")
        const dec = (min) => (min / 60).toFixed(2).replace(".", ",")
        const head = ["Empleado", "Rol", "Fecha", "Planificado", "Horas planificadas", "Entradas", "Salidas", "Horas fichadas", "Horas fichadas (decimal)",
            "Horas computables", "Horas computables (decimal)", "Estado", "Ausencia", "Minutos tarde", "Minutos antes de hora (entrada)", "Minutos antes de hora (salida)", "A revisar"]
        const REV = { early: "entró antes", extra: "extra", outside: "salida lejos del local", forgot: "salida olvidada" }
        const ST = { pending: "pendiente", authorized: "autorizada", approved: "aceptada", rejected: "no se cuenta" }
        const rows = [head]
        for (const p of data.employees) {
            for (const d of p.days) {
                if (!d.plannedMin && !d.entries.length && !d.absence) continue
                const valid = d.entries.filter((e) => e.status !== "voided")
                rows.push([
                    p.name, p.role, d.date, d.planned.map((s) => `${s.start}-${s.end}`).join(" / "), hm(d.plannedMin),
                    valid.map((e) => time(e.in)).join(" / "), valid.map((e) => time(e.out) || "sin salida").join(" / "),
                    hm(d.workedMin), dec(d.workedMin), hm(d.computableMin), dec(d.computableMin),
                    STATUS_TEXT[d.status] || d.status, d.absence || "", d.lateMin || "", d.arrivedEarlyMin || "", d.earlyMin || "",
                    d.reviews.map((x) => `${REV[x.kind]} ${hm(x.min)} (${ST[x.status]})`).join(" / "),
                ])
            }
            const t = p.totals
            rows.push([p.name, "TOTAL", `${r.from} a ${r.to}`, "", hm(t.plannedDueMin), "", "", hm(t.workedMin), dec(t.workedMin), hm(t.computableMin), dec(t.computableMin),
                `${t.faltas} faltas · ${t.tardanzas} llegadas tarde`, `${t.ausencias} días`, t.lateMin || "", "", "",
                data.withMoney ? `Base (${t.baseFrom}) ${hm(t.baseMin)} · Faltante ${hm(t.shortMin)} · Extra ${hm(t.extraMin)}` : `${t.pendingReviews} a revisar`])
        }
        const csv = "\uFEFF" + rows.map((row) => row.map(csvCell).join(";")).join("\r\n")
        const safeName = `horas-${r.from}-a-${r.to}.csv`
        res.set("Content-Type", "text/csv; charset=utf-8")
        res.set("Content-Disposition", `attachment; filename="${safeName}"`)
        res.set("Cache-Control", "no-store")
        await audit(req, "horarios", "ok", `descarga de horas ${req.branchDoc.name} ${r.from} a ${r.to}`)
        return res.status(200).send(csv)
    } catch (error) { return fail(res, "Admin summary csv", error) }
})

// Escrituras del dueño
const ownerWrite = (fn, label) => async (req, res) => {
    try {
        const out = await fn(ownerScope(req, req.branchDoc), req)
        if (out.status < 300) await audit(req, "horarios", "ok", `${label} · ${req.branchDoc.name}`)
        return send(res, out)
    } catch (error) { return fail(res, `Admin ${label}`, error) }
}
const parsedBody = (schema, fn) => async (scope, req) => {
    const p = schema.safeParse(req.body)
    return p.success ? fn(scope, p.data, req) : { status: 400, body: { code: "VALIDATION_ERROR", fields: p.error.issues.slice(0, 10).map((i) => ({ path: i.path.join("."), message: i.message })) } }
}
const validRule = (req, res, next) => (OBJECT_ID.test(req.params.ruleId || "") ? next() : res.status(404).json({ code: "NOT_FOUND" }))
const validAbs = (req, res, next) => (OBJECT_ID.test(req.params.absenceId || "") ? next() : res.status(404).json({ code: "NOT_FOUND" }))

scheduleRouter.post("/admin/schedule/:branchId/rules", ...ownerB, ownerEnabled, ownerSign("horarios"), ownerWrite(parsedBody(ruleIn, (s, d) => createRule(s, d)), "horario nuevo"))
scheduleRouter.post("/admin/schedule/:branchId/rules/:ruleId", ...ownerB, ownerEnabled, validRule, ownerSign("horarios"), ownerWrite(parsedBody(ruleIn, (s, d, req) => updateRule(s, req.params.ruleId, d)), "horario editado"))
scheduleRouter.post("/admin/schedule/:branchId/rules/:ruleId/remove", ...ownerB, ownerEnabled, validRule, ownerSign("horarios"), ownerWrite((s, req) => removeRule(s, req.params.ruleId), "horario borrado"))
scheduleRouter.post("/admin/schedule/:branchId/days", ...ownerB, ownerEnabled, ownerSign("horarios"), ownerWrite(parsedBody(daysIn, (s, d) => setDays(s, d)), "excepción de días"))
scheduleRouter.post("/admin/schedule/:branchId/days/remove", ...ownerB, ownerEnabled, ownerSign("horarios"), ownerWrite(parsedBody(daysRemoveIn, (s, d) => removeDays(s, d)), "excepción quitada"))
scheduleRouter.post("/admin/schedule/:branchId/absences", ...ownerB, ownerEnabled, ownerSign("horarios"), ownerWrite(parsedBody(absenceIn, (s, d) => createAbsence(s, d)), "ausencia"))
scheduleRouter.post("/admin/schedule/:branchId/absences/:absenceId/remove", ...ownerB, ownerEnabled, validAbs, ownerSign("horarios"), ownerWrite((s, req) => removeAbsence(s, req.params.absenceId), "ausencia anulada"))
scheduleRouter.post("/admin/schedule/:branchId/copy-week", ...ownerB, ownerEnabled, ownerSign("horarios"), ownerWrite(parsedBody(copyWeekIn, (s, d) => copyWeek(s, d)), "semana copiada"))
scheduleRouter.post("/admin/schedule/:branchId/publish", ...ownerB, ownerEnabled, ownerSign("horarios"), ownerWrite((s) => publish(s), "publicado"))
scheduleRouter.post("/admin/schedule/:branchId/discard", ...ownerB, ownerEnabled, ownerSign("horarios"), ownerWrite((s) => discard(s), "cambios descartados"))

// ── Fichajes: corregir, anular y cargar a mano (solo el dueño, siempre con motivo) ──
const reasonIn = z.string().trim().min(3).max(200).refine((v) => !/[\u0000-\u001F\u007F]/.test(v), "Caracteres inválidos")
const isoIn = z.string().max(40).refine((v) => !Number.isNaN(Date.parse(v)), "Fecha inválida")
const correctIn = z.strictObject({ inAt: isoIn.optional(), outAt: isoIn.optional(), reason: reasonIn })
    .refine((v) => v.inAt || v.outAt, "Sin cambios")
const manualIn = z.strictObject({ employeeId: objectId, inAt: isoIn, outAt: isoIn, reason: reasonIn })
const voidIn = z.strictObject({ reason: reasonIn })
const validEntry = (req, res, next) => (OBJECT_ID.test(req.params.entryId || "") ? next() : res.status(404).json({ code: "NOT_FOUND" }))

// Horario de una jornada válido: entrada antes que salida, hasta 24 h, nada en el
// futuro ni de hace más de 400 días, y sin pisar otra jornada de la misma persona
// (si no, se podrían duplicar horas cargando dos fichajes encima).
async function entryProblem(tenantId, employeeId, inAt, outAt, exceptId) {
    const now = Date.now()
    if (inAt > now || (outAt && outAt > now)) return "ENTRY_IN_FUTURE"
    if (inAt < now - 400 * 24 * 60 * 60 * 1000) return "ENTRY_TOO_OLD"
    if (outAt && (outAt <= inAt || outAt - inAt > MAX_ENTRY_MS)) return "ENTRY_INVALID_SPAN"
    const end = outAt || now
    const clash = await TimeEntry.findOne({
        tenantId, employeeId, status: { $ne: "voided" }, ...(exceptId ? { _id: { $ne: exceptId } } : {}),
        inAt: { $lt: new Date(end) }, $or: [{ outAt: null }, { outAt: { $gt: new Date(inAt) } }],
    }).select("_id").lean()
    return clash ? "ENTRY_OVERLAP" : null
}
const ownerActor = (req) => ({ id: req.owner.empId, name: req.owner.name, role: "admin" })

scheduleRouter.post("/admin/schedule/entries/:entryId/correct", ...ownerGuards, validEntry, ownerSign("horarios"), async (req, res) => {
    const parsed = correctIn.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    try {
        const en = await TimeEntry.findOne({ _id: req.params.entryId, tenantId: req.tenant.tenantId, status: { $ne: "voided" } }).lean()
        if (!en) return res.status(404).json({ code: "NOT_FOUND" })
        const branch = await Branch.findOne({ _id: en.branchId, tenantId: req.tenant.tenantId }).select("timezone name").lean()
        if (!branch) return res.status(404).json({ code: "NOT_FOUND" })
        const inAt = parsed.data.inAt ? Date.parse(parsed.data.inAt) : new Date(en.inAt).getTime()
        const outAt = parsed.data.outAt ? Date.parse(parsed.data.outAt) : (en.outAt ? new Date(en.outAt).getTime() : null)
        const problem = await entryProblem(en.tenantId, en.employeeId, inAt, outAt, en._id)
        if (problem) return res.status(409).json({ code: problem })
        const set = { inAt: new Date(inAt), workDate: T.ymdIn(branch.timezone, inAt) }
        if (outAt) Object.assign(set, { outAt: new Date(outAt), status: "closed", outSource: parsed.data.outAt ? "admin" : en.outSource })
        // El dueño puso la salida a mano: esa es la hora (ya no hay salida lejana ni olvido que revisar)
        if (parsed.data.outAt) {
            Object.assign(set, { outOutside: false, systemOutAt: null })
            if (en.status === "auto_closed") set["decisions.forgot"] = { status: "approved", by: ownerActor(req), at: new Date(), note: parsed.data.reason }
        }
        const corr = {
            at: new Date(), by: ownerActor(req), reason: parsed.data.reason,
            inFrom: parsed.data.inAt ? en.inAt : null, inTo: parsed.data.inAt ? new Date(inAt) : null,
            outFrom: parsed.data.outAt ? en.outAt : null, outTo: parsed.data.outAt ? new Date(outAt) : null,
        }
        // Condición: el fichaje sigue como lo leímos (otra corrección en paralelo no se pisa)
        const u = await TimeEntry.updateOne({ _id: en._id, updatedAt: en.updatedAt, status: { $ne: "voided" } }, { $set: set, $push: { corrections: corr } }, { runValidators: true })
        if (!u.modifiedCount) return res.status(409).json({ code: "ENTRY_CHANGED" })
        await audit(req, "horarios", "ok", `corrección de fichaje ${en.employeeName} ${en.workDate}: ${parsed.data.reason}`)
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Entry correct", error) }
})

scheduleRouter.post("/admin/schedule/entries/:entryId/void", ...ownerGuards, validEntry, ownerSign("horarios"), async (req, res) => {
    const parsed = voidIn.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    try {
        const en = await TimeEntry.findOneAndUpdate(
            { _id: req.params.entryId, tenantId: req.tenant.tenantId, status: { $ne: "voided" } },
            { $set: { status: "voided", voidedAt: new Date(), voidedBy: ownerActor(req), voidReason: parsed.data.reason } },
            { returnDocument: "before" }
        ).select("employeeName workDate").lean()
        if (!en) return res.status(404).json({ code: "NOT_FOUND" })
        await audit(req, "horarios", "ok", `fichaje anulado ${en.employeeName} ${en.workDate}: ${parsed.data.reason}`)
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Entry void", error) }
})

// ── Revisar: aceptar o no contar una parte de la jornada (solo el dueño, definitivo) ──
// Las horas cuentan hasta que el dueño las rechace. "Se olvidó la salida" solo se acepta
// (para cambiar la hora está Corregir).
const reviewIn = z.strictObject({
    kind: z.enum(["early", "extra", "outside", "forgot"]),
    decision: z.enum(["approved", "rejected"]),
    note: z.string().trim().max(200).refine((v) => !/[\u0000-\u001F\u007F]/.test(v)).optional(),
}).refine((v) => v.kind !== "forgot" || v.decision === "approved", "Para cambiar la hora usá Corregir")
const REVIEW_TEXT = { early: "entrada antes de hora", extra: "horas extra", outside: "salida lejos del local", forgot: "salida olvidada" }

scheduleRouter.post("/admin/schedule/entries/:entryId/review", ...ownerGuards, validEntry, ownerSign("horarios"), async (req, res) => {
    const parsed = reviewIn.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const { kind, decision, note } = parsed.data
    try {
        const en = await TimeEntry.findOneAndUpdate(
            { _id: req.params.entryId, tenantId: req.tenant.tenantId, status: { $in: ["closed", "auto_closed", "open"] } },
            { $set: { [`decisions.${kind}`]: { status: decision, by: ownerActor(req), at: new Date(), note: note || "" } } },
            { returnDocument: "after", runValidators: true }
        ).select("employeeName workDate").lean()
        if (!en) return res.status(404).json({ code: "NOT_FOUND" })
        await audit(req, "horarios", "ok", `${REVIEW_TEXT[kind]} ${decision === "approved" ? "aceptada" : "no se cuenta"} · ${en.employeeName} ${en.workDate}${note ? `: ${note}` : ""}`)
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Entry review", error) }
})

scheduleRouter.post("/admin/schedule/:branchId/entries", ...ownerB, ownerEnabled, ownerSign("horarios"), async (req, res) => {
    const parsed = manualIn.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    try {
        const scope = ownerScope(req, req.branchDoc)
        const emp = await Employee.findOne({ _id: parsed.data.employeeId, tenantId: scope.tenantId, role: { $in: SCHEDULE_ROLES }, branchIds: scope.branchId }).select("name").lean()
        if (!emp) return res.status(400).json({ code: "INVALID_EMPLOYEES" })
        const inAt = Date.parse(parsed.data.inAt)
        const outAt = Date.parse(parsed.data.outAt)
        const problem = await entryProblem(scope.tenantId, emp._id, inAt, outAt, null)
        if (problem) return res.status(409).json({ code: problem })
        await TimeEntry.create({
            tenantId: scope.tenantId, branchId: scope.branchId, outBranchId: scope.branchId, employeeId: emp._id, employeeName: emp.name,
            workDate: T.ymdIn(scope.tz, inAt), inAt: new Date(inAt), outAt: new Date(outAt), source: "manual", status: "closed", outSource: "admin",
            createdBy: ownerActor(req), corrections: [{ at: new Date(), by: ownerActor(req), inTo: new Date(inAt), outTo: new Date(outAt), reason: parsed.data.reason }],
            expireAt: new Date(inAt + RETENTION_MS),
        })
        await audit(req, "horarios", "ok", `fichaje cargado a mano ${emp.name} ${T.ymdIn(scope.tz, inAt)}: ${parsed.data.reason}`)
        return res.status(201).json({ ok: true })
    } catch (error) { return fail(res, "Entry manual", error) }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Equipos del local
// ═════════════════════════════════════════════════════════════════════════════
// Distancia en metros entre dos puntos (fórmula del semiverseno)
function distanceM(lat1, lng1, lat2, lng2) {
    const R = 6371000
    const rad = (d) => (d * Math.PI) / 180
    const a = Math.sin(rad(lat2 - lat1) / 2) ** 2 + Math.cos(rad(lat1)) * Math.cos(rad(lat2)) * Math.sin(rad(lng2 - lng1) / 2) ** 2
    return Math.round(2 * R * Math.asin(Math.min(1, Math.sqrt(a))))
}

const clockIn = z.strictObject({
    employeeId: objectId,
    pin: pinIn,
    action: z.enum(["in", "out"]),
    geo: z.strictObject({ lat: z.number().min(-90).max(90), lng: z.number().min(-180).max(180), accuracy: z.number().min(0).max(100000) }),
})

scheduleRouter.post("/device/clock", clockLimiter, deviceAuth, async (req, res) => {
    // Sin internet no se ficha: la hora tiene que ser la del servidor al momento
    if (req.offline) return res.status(409).json({ code: "CLOCK_NEEDS_INTERNET" })
    const parsed = clockIn.safeParse(req.body)
    if (!parsed.success) return bad(res)
    const { employeeId, pin, action, geo } = parsed.data
    const { tenantId, branchId } = req.device
    try {
        const settings = await loadSettings(tenantId)
        if (!settings.enabled || !settings.clock.enabled) return res.status(403).json({ code: "CLOCK_DISABLED" })
        // "Fichar solo en equipos del local": en el celular personal de un empleado no se ficha
        if (settings.clock.fixedOnly && req.device.personal) return res.status(403).json({ code: "CLOCK_FIXED_ONLY" })
        const emp = await Employee.findOne({ _id: employeeId, tenantId, active: true, role: { $in: SCHEDULE_ROLES }, branchIds: branchId }).select("name role").lean()
        // Mismo código si no existe o es de otro local (no confirma quién trabaja acá)
        if (!emp) return res.status(401).json({ code: "PIN_INVALID" })
        const check = await checkEmployeePin(employeeId, tenantId, pin)
        if (!check.ok) return res.status(check.status).json(check.body)

        const branch = await Branch.findOne({ _id: branchId, tenantId }).select("location timezone").lean()
        const coords = branch?.location?.coordinates
        if (!coords) return res.status(409).json({ code: "BRANCH_NO_LOCATION" })
        const tz = branch.timezone
        const now = Date.now()
        const workDate = T.ymdIn(tz, now)
        const dist = distanceM(geo.lat, geo.lng, coords[1], coords[0])
        const accuracy = Math.round(geo.accuracy)
        const outside = accuracy > settings.clock.maxAccuracyM || dist > settings.clock.radiusM
        const geoRec = { distanceM: dist, accuracyM: accuracy }
        const scope = { tenantId, branchId: String(branchId), tz }
        const empRef = { id: String(emp._id), role: emp.role }
        const pubFor = async (date, bId = branchId) => personIndex(T.buildIndex(await loadPlan({ tenantId, branchId: String(bId), tz }, date, date, [String(emp._id)]), "pub"), empRef)

        // Entrada olvidada de otro día: se cierra sola (a la hora que propone el sistema) antes de seguir
        const stale = await TimeEntry.find({ tenantId, employeeId: emp._id, status: "open", inAt: { $lt: new Date(now - STALE_OPEN_MS) } }).lean()
        for (const en of stale) await autoCloseStale({ tz }, [en], await pubFor(en.workDate, en.branchId), new Map([[String(emp._id), emp.role]]))
        const closedStale = stale.find((en) => en.status === "auto_closed")

        if (action === "in") {
            // La entrada sí exige estar en el local: desde la calle o en camino no se puede
            if (outside) {
                const reason = accuracy > settings.clock.maxAccuracyM ? "inaccurate" : "out_of_range"
                await ClockRejection.create({ tenantId, branchId, employeeId: emp._id, deviceId: req.device._id, workDate, at: new Date(now), action, reason, distanceM: dist, accuracyM: accuracy, expireAt: new Date(now + REJECTION_TTL_MS) }).catch(() => {})
                console.warn(`Fichaje rechazado 🟠 ${emp.name} · ${reason} · ${dist} m ±${accuracy} m · equipo ${req.device.name}`)
                return reason === "inaccurate"
                    ? res.status(422).json({ code: "LOCATION_INACCURATE", accuracyM: accuracy, maxM: settings.clock.maxAccuracyM })
                    : res.status(403).json({ code: "OUT_OF_RANGE", distanceM: dist, radiusM: settings.clock.radiusM })
            }
            let entry
            try {
                entry = await TimeEntry.create({
                    tenantId, branchId, employeeId: emp._id, employeeName: emp.name, workDate, inAt: new Date(now), inGeo: geoRec,
                    inDeviceId: req.device._id, status: "open", expireAt: new Date(now + RETENTION_MS),
                })
            } catch (error) {
                if (error?.code === 11000) {
                    const cur = await TimeEntry.findOne({ tenantId, employeeId: emp._id, status: "open" }).select("inAt").lean()
                    return res.status(409).json({ code: "ALREADY_IN", since: cur?.inAt || null })
                }
                throw error
            }
            clearAccess(emp._id)
            // ¿Llegó a horario o antes? (contra lo publicado de hoy)
            const day = T.resolveDay(await pubFor(workDate), empRef, workDate)
            const first = day.shifts.map((s) => T.shiftSpan(workDate, s, tz)).sort((a, b) => a.startAt - b.startAt)[0]
            const diffMs = first ? now - first.startAt : 0
            const grace = settings.clock.graceMin * 60000
            console.info(`Fichaje · entrada · ${emp.name} · ${dist} m · equipo ${req.device.name}`)
            return res.status(201).json({
                action, at: entry.inAt, name: emp.name, shift: first ? { start: first.start, end: first.end } : null,
                lateMin: first && diffMs > grace ? Math.round(diffMs / 60000) : 0,
                earlyMin: first && -diffMs > grace ? Math.round(-diffMs / 60000) : 0,
                forgotBefore: closedStale ? closedStale.inAt : null,
            })
        }

        // Salida. Lejos del local (o con ubicación imprecisa) NO se rechaza: si se rechazara,
        // la jornada quedaría abierta, que es peor. Se guarda la hora real y la que propone
        // el sistema (última acción en un equipo o fin del turno), y queda para que el dueño
        // la acepte, la rechace o ponga otra. Cuenta la real hasta que la rechace.
        const open = await TimeEntry.findOne({ tenantId, employeeId: emp._id, status: "open" }).lean()
        if (!open) return res.status(409).json({ code: "NOT_IN", staleSince: closedStale ? closedStale.inAt : null })
        const set = { outAt: new Date(now), outGeo: geoRec, outDeviceId: req.device._id, outBranchId: branchId, status: "closed", outSource: "employee", outOutside: outside }
        if (outside) set.systemOutAt = new Date(proposedOut({ tz }, await pubFor(open.workDate, open.branchId), empRef, open, now))
        const entry = await TimeEntry.findOneAndUpdate({ _id: open._id, status: "open" }, { $set: set }, { returnDocument: "after" }).lean()
        if (!entry) return res.status(409).json({ code: "NOT_IN" })
        clearAccess(emp._id)
        const minutes = Math.max(0, Math.round((now - new Date(entry.inAt).getTime()) / 60000))
        console.info(`Fichaje · salida${outside ? " LEJOS DEL LOCAL" : ""} · ${emp.name} · ${minutes} min · ${dist} m · equipo ${req.device.name}`)
        return res.status(200).json({ action, at: entry.outAt, name: emp.name, inAt: entry.inAt, minutes, outside, distanceM: outside ? dist : undefined })
    } catch (error) { return fail(res, "Device clock", error) }
})

// ── Mi horario: cada empleado ve lo publicado y sus fichajes ─────────────────
// (fuera de su turno también: es lo único que puede ver)
scheduleRouter.get("/device/schedule/me", deviceLimiter, deviceAuth, requireStaff(SCHEDULE_ROLES, { offShiftOk: true }), async (req, res) => {
    const r = rangeOf(req, MAX_MY_DAYS)
    if (!r) return bad(res)
    try {
        const settings = await loadSettings(req.device.tenantId)
        if (!settings.enabled) return res.status(403).json({ code: "SCHEDULING_DISABLED" })
        const scope = { tenantId: req.device.tenantId, branchId: String(req.device.branchId), tz: req.branch.timezone }
        const data = await summary(scope, r.from, r.to, settings, { employeeId: req.staff.id, forStaff: true })
        const me = data.employees[0] || { totals: {}, days: [] }
        return res.status(200).json({ today: data.today, timezone: data.timezone, from: r.from, to: r.to, clock: settings.clock.enabled, totals: me.totals, days: me.days })
    } catch (error) { return fail(res, "Device my schedule", error) }
})

// ── Quien gestiona desde el equipo (Caja / Encargado habilitado, o el dueño) ──
const deviceManager = async (req, res, next) => {
    try {
        const settings = await loadSettings(req.device.tenantId)
        if (!settings.enabled) return res.status(403).json({ code: "SCHEDULING_DISABLED" })
        const isOwner = req.staff.role === "admin"
        const allowed = isOwner || (settings.managers === "admin_encargado" && settings.managerBranchIds.includes(String(req.device.branchId)))
        if (!allowed) return res.status(403).json({ code: "FORBIDDEN" })
        req.sched = settings
        req.scope = {
            tenantId: req.device.tenantId, branchId: String(req.device.branchId), tz: req.branch.timezone,
            actor: { id: oid(req.staff.id), name: req.staff.name, role: req.staff.role }, isOwner,
        }
        next()
    } catch (error) { return fail(res, "deviceManager", error) }
}
const mgr = [deviceLimiter, deviceAuth, requireStaff(MANAGER_ROLES), deviceManager]
// Cada cambio con la clave de quien está en el equipo (y sin internet no se gestiona)
const managerWrite = (schema, fn, label) => async (req, res) => {
    if (req.offline) return res.status(409).json({ code: "NEEDS_INTERNET" })
    const { pin, ...body } = req.body || {}
    if (!pinIn.safeParse(pin).success) return bad(res)
    const parsed = schema ? schema.safeParse(body) : { success: true, data: null }
    if (!parsed.success) return bad(res)
    try {
        const check = await checkEmployeePin(req.staff.id, req.device.tenantId, pin)
        if (!check.ok) return res.status(check.status).json(check.body)
        const out = await fn(req.scope, parsed.data, req)
        if (out.status < 300) console.info(`Horarios · ${label} · por ${req.staff.name} (${req.staff.role}) · equipo ${req.device.name}`)
        return send(res, out)
    } catch (error) { return fail(res, `Device ${label}`, error) }
}
const emptyIn = z.strictObject({})

scheduleRouter.get("/device/schedule/calendar", ...mgr, async (req, res) => {
    const r = rangeOf(req, MAX_CALENDAR_DAYS)
    if (!r) return bad(res)
    try { return res.status(200).json(await calendar(req.scope, r.from, r.to)) } catch (error) { return fail(res, "Device calendar", error) }
})
scheduleRouter.get("/device/schedule/attendance", ...mgr, async (req, res) => {
    // Solo hoy y la última semana: el histórico de horas es del dueño
    const date = req.query.date
    const today = T.todayIn(req.scope.tz)
    if (!T.isYmd(date) || date > today || T.daysBetween(date, today) > 7) return bad(res)
    try { return res.status(200).json(await attendance(req.scope, req.sched, date)) } catch (error) { return fail(res, "Device attendance", error) }
})
// Caja / Encargado autoriza la entrada antes de hora o las horas extra de alguien de su local
// (de hoy o la última semana). La decisión final es del dueño: lo que él ya decidió no se pisa.
const authorizeIn = z.strictObject({ kind: z.enum(["early", "extra"]) })
scheduleRouter.post("/device/schedule/entries/:entryId/authorize", ...mgr, validEntry, managerWrite(authorizeIn, async (scope, d, req) => {
    const today = T.todayIn(scope.tz)
    const field = `decisions.${d.kind}`
    const en = await TimeEntry.findOneAndUpdate(
        {
            _id: req.params.entryId, tenantId: scope.tenantId, branchId: scope.branchId, status: { $ne: "voided" },
            workDate: { $gte: T.addDays(today, -7), $lte: today },
            $or: [{ [field]: null }, { [`${field}.status`]: "authorized" }],
        },
        { $set: { [field]: { status: "authorized", by: scope.actor, at: new Date(), note: "" } } },
        { returnDocument: "after" }
    ).select("_id").lean()
    return en ? { status: 200, body: { ok: true } } : { status: 404, body: { code: "NOT_FOUND" } }
}, "autorización de horas"))

scheduleRouter.post("/device/schedule/rules", ...mgr, managerWrite(ruleIn, (s, d) => createRule(s, d), "horario nuevo"))
scheduleRouter.post("/device/schedule/rules/:ruleId", ...mgr, validRule, managerWrite(ruleIn, (s, d, req) => updateRule(s, req.params.ruleId, d), "horario editado"))
scheduleRouter.post("/device/schedule/rules/:ruleId/remove", ...mgr, validRule, managerWrite(emptyIn, (s, _d, req) => removeRule(s, req.params.ruleId), "horario borrado"))
scheduleRouter.post("/device/schedule/days", ...mgr, managerWrite(daysIn, (s, d) => setDays(s, d), "excepción de días"))
scheduleRouter.post("/device/schedule/days/remove", ...mgr, managerWrite(daysRemoveIn, (s, d) => removeDays(s, d), "excepción quitada"))
scheduleRouter.post("/device/schedule/absences", ...mgr, managerWrite(absenceIn, (s, d) => createAbsence(s, d), "ausencia"))
scheduleRouter.post("/device/schedule/absences/:absenceId/remove", ...mgr, validAbs, managerWrite(emptyIn, (s, _d, req) => removeAbsence(s, req.params.absenceId), "ausencia anulada"))
scheduleRouter.post("/device/schedule/copy-week", ...mgr, managerWrite(copyWeekIn, (s, d) => copyWeek(s, d), "semana copiada"))
scheduleRouter.post("/device/schedule/publish", ...mgr, managerWrite(emptyIn, (s) => publish(s), "publicado"))
scheduleRouter.post("/device/schedule/discard", ...mgr, managerWrite(emptyIn, (s) => discard(s), "cambios descartados"))

module.exports = scheduleRouter
module.exports.loadSettings = loadSettings
module.exports.distanceM = distanceM
module.exports.shiftAccess = shiftAccess
module.exports.clearAccess = clearAccess
module.exports.summary = summary