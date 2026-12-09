// ─────────────────────────────────────────────────────────────────────────────
// Fechas y horarios del personal, sin librerías.
//
// Reglas para que el calendario nunca se corra:
//   - Un DÍA es un texto "AAAA-MM-DD" (fecha del local). Las cuentas de días se
//     hacen con Date.UTC: no existe el cambio de hora en UTC, así que sumar un
//     día siempre da el día siguiente, y los bisiestos y los meses de 28 a 31
//     días salen solos (2028-02-28 + 1 = 2028-02-29; 2027-02-28 + 1 = 2027-03-01).
//   - "Hoy" sale SIEMPRE del reloj del servidor (Date.now()) pasado a la zona del
//     local, nunca del equipo: un celular con la hora mal no cambia nada.
//   - Una HORA del turno ("21:00") es hora del local. Para saber cuánto dura de
//     verdad se pasa a instante UTC con el desfase de ESE momento (Intl), así un
//     turno nocturno del cambio de hora dura 7 o 9 horas reales, no las del reloj.
//   - Un turno que termina antes de empezar (20:00 a 02:00) cruza la medianoche y
//     pertenece al día en que empieza.
// ─────────────────────────────────────────────────────────────────────────────
const YMD = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/
const DAY_MS = 24 * 60 * 60 * 1000

const pad = (n) => String(n).padStart(2, "0")
const parts = (ymd) => ymd.split("-").map(Number)
const fromUtc = (t) => { const d = new Date(t); return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}` }
const utcOf = (ymd) => { const [y, m, d] = parts(ymd); return Date.UTC(y, m - 1, d) }

// Fecha real del calendario (2026-02-30 tiene el formato bien pero no existe)
const isYmd = (v) => typeof v === "string" && YMD.test(v) && fromUtc(utcOf(v)) === v
const addDays = (ymd, n) => fromUtc(utcOf(ymd) + n * DAY_MS)
const weekday = (ymd) => new Date(utcOf(ymd)).getUTCDay() // 0 = domingo
const daysBetween = (a, b) => Math.round((utcOf(b) - utcOf(a)) / DAY_MS) // b - a, en días
const daysInMonth = (y, m) => new Date(Date.UTC(y, m, 0)).getUTCDate() // m de 1 a 12
const toMin = (hhmm) => Number(hhmm.slice(0, 2)) * 60 + Number(hhmm.slice(3, 5))

// Lista de días entre dos fechas (incluidas)
function dayRange(from, to) {
    const out = []
    for (let d = from; d <= to; d = addDays(d, 1)) out.push(d)
    return out
}

// ── Zona horaria ──────────────────────────────────────────────────────────────
const fmtCache = new Map()
function partsIn(tz, t) {
    let f = fmtCache.get(tz)
    if (!f) {
        f = new Intl.DateTimeFormat("en-US", { timeZone: tz, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" })
        if (fmtCache.size > 50) fmtCache.clear()
        fmtCache.set(tz, f)
    }
    const o = {}
    for (const p of f.formatToParts(new Date(t))) o[p.type] = p.value
    return o
}
// Desfase de la zona en ese instante, en minutos (Madrid en verano = +120)
function offsetMin(tz, t) {
    const p = partsIn(tz, t)
    const asUtc = Date.UTC(Number(p.year), Number(p.month) - 1, Number(p.day), Number(p.hour) % 24, Number(p.minute), Number(p.second))
    return Math.round((asUtc - Math.floor(t / 1000) * 1000) / 60000)
}
// Fecha del local para un instante
const ymdIn = (tz, t = Date.now()) => { const p = partsIn(tz, t); return `${p.year}-${p.month}-${p.day}` }
const hhmmIn = (tz, t) => { const p = partsIn(tz, t); return `${pad(Number(p.hour) % 24)}:${p.minute}` }
// Hoy en el local, con el reloj del servidor
const todayIn = (tz) => ymdIn(tz, Date.now())

// Instante (ms UTC) de una fecha + hora del local. Si la hora no existe (se
// adelantó el reloj: 02:30 del último domingo de marzo en Madrid) cae en la
// hora siguiente, que es lo que marcaría un reloj de pared.
function localToUtc(ymd, hhmm, tz) {
    const [y, m, d] = parts(ymd)
    const guess = Date.UTC(y, m - 1, d, Number(hhmm.slice(0, 2)), Number(hhmm.slice(3, 5)))
    const o1 = offsetMin(tz, guess)
    let t = guess - o1 * 60000
    const o2 = offsetMin(tz, t)
    if (o2 !== o1) t = guess - o2 * 60000
    return t
}

// Turno de un día → instantes de inicio y fin y minutos reales
function shiftSpan(ymd, shift, tz) {
    const startAt = localToUtc(ymd, shift.start, tz)
    const endDay = toMin(shift.end) <= toMin(shift.start) ? addDays(ymd, 1) : ymd
    const endAt = localToUtc(endDay, shift.end, tz)
    return { start: shift.start, end: shift.end, startAt, endAt, min: Math.max(0, Math.round((endAt - startAt) / 60000)) }
}

// ── Validación de turnos de un día ────────────────────────────────────────────
// Máximo 3 tramos, cada uno de 15 min a 16 h, sin pisarse entre sí.
function shiftsProblem(shifts) {
    if (!Array.isArray(shifts) || shifts.length > 3) return "TOO_MANY_SHIFTS"
    const spans = []
    for (const s of shifts) {
        if (!s || !HHMM.test(s.start) || !HHMM.test(s.end) || s.start === s.end) return "INVALID_SHIFT"
        const a = toMin(s.start)
        let b = toMin(s.end)
        if (b <= a) b += 1440
        if (b - a < 15 || b - a > 16 * 60) return "INVALID_SHIFT_LENGTH"
        spans.push([a, b])
    }
    spans.sort((x, y) => x[0] - y[0])
    for (let i = 1; i < spans.length; i++) if (spans[i][0] < spans[i - 1][1]) return "SHIFTS_OVERLAP"
    return null
}

// ═════════════════════════════════════════════════════════════════════════════
//  Qué le toca a cada empleado cada día
// ═════════════════════════════════════════════════════════════════════════════
// Capas (gana la primera que aplique):
//   1. Ausencia (vacaciones, baja, permiso, libre)        → no trabaja
//   2. Excepción de ese día para esa persona               → esos turnos (vacío = libre)
//   3. Rango (semana, quincena, mes o fechas a medida)     → turnos de ese día de la semana
//   4. Horario fijo por días de la semana                  → idem
// Entre dos reglas de la misma capa gana la más específica (persona > rol > todos)
// y, si empatan, la última editada. La regla que gana decide el día entero: si no
// tiene ese día de la semana, ese día es libre.
//
// view "edit" = lo que está cargando quien gestiona (con borradores)
// view "pub"  = lo publicado: lo que ven los empleados y lo que se usa para las horas
const ruleData = (r, view) => (view === "pub" ? r.pub : (r.removed || r.archived ? null : r))
const dayData = (o, view) => (view === "pub" ? o.pub : (o.removed ? null : o))

function specificity(target, emp) {
    if ((target.employeeIds || []).some((id) => String(id) === emp.id)) return 3
    if ((target.roles || []).includes(emp.role)) return 2
    if (target.all) return 1
    return 0
}

function buildIndex({ rules = [], days = [], absences = [] }, view) {
    const byDay = new Map()
    for (const o of days) {
        const d = dayData(o, view)
        if (d) byDay.set(`${o.employeeId}|${o.date}`, { shifts: d.shifts || [], id: String(o._id) })
    }
    const live = []
    for (const r of rules) {
        const d = ruleData(r, view)
        if (d) live.push({ id: String(r._id), updatedAt: new Date(r.updatedAt || 0).getTime(), ...d })
    }
    const absByEmp = new Map()
    for (const a of absences) {
        const k = String(a.employeeId)
        absByEmp.set(k, [...(absByEmp.get(k) || []), a])
    }
    return { byDay, live, absByEmp }
}

// Turnos planificados de una persona en un día (sin pasar a instantes)
function resolveDay(index, emp, date) {
    const abs = (index.absByEmp.get(emp.id) || []).find((a) => a.from <= date && date <= a.to)
    if (abs) return { shifts: [], absence: abs.type, absenceId: String(abs._id), source: "absence" }
    const ov = index.byDay.get(`${emp.id}|${date}`)
    if (ov) return { shifts: ov.shifts, source: "day", dayId: ov.id }
    let best = null
    for (const r of index.live) {
        if (r.from && date < r.from) continue
        if (r.to && date > r.to) continue
        const spec = specificity(r.target || {}, emp)
        if (!spec) continue
        const rank = (r.kind === "range" ? 10 : 0) + spec
        if (!best || rank > best.rank || (rank === best.rank && r.updatedAt > best.r.updatedAt)) best = { r, rank }
    }
    if (!best) return { shifts: [], source: null }
    const wd = weekday(date)
    const entry = (best.r.days || []).find((d) => d.day === wd)
    return { shifts: entry ? entry.shifts : [], source: "rule", ruleId: best.r.id }
}

// ── Avisos de límites legales (España, Estatuto de los Trabajadores) ─────────
//   descanso: menos de 12 h entre el fin de una jornada y el inicio de la siguiente (art. 34.3)
//   jornada:  más de 9 h de trabajo efectivo en un día (art. 34.3, salvo convenio)
//   semanal:  la semana (lunes a domingo) sin un día y medio seguido libre (art. 37.1) → se marca el domingo
const REST_MIN = 12 * 60
const DAY_LIMIT_MIN = 9 * 60
function legalWarnings(daysOut, tz) {
    // daysOut: [{ date, spans: [{startAt, endAt, min}] }] ordenados por fecha
    const warn = new Map()
    const add = (date, w) => warn.set(date, [...new Set([...(warn.get(date) || []), w])])
    let prevEnd = null
    for (const d of daysOut) {
        const total = d.spans.reduce((n, s) => n + s.min, 0)
        if (total > DAY_LIMIT_MIN) add(d.date, "jornada")
        if (d.spans.length) {
            const first = Math.min(...d.spans.map((s) => s.startAt))
            if (prevEnd !== null && first > prevEnd && (first - prevEnd) / 60000 < REST_MIN) add(d.date, "descanso")
            prevEnd = Math.max(...d.spans.map((s) => s.endAt))
        }
    }
    // Descanso semanal de 36 h seguidas dentro de cada semana completa (lunes a domingo)
    for (let i = 0; i < daysOut.length; i++) {
        if (weekday(daysOut[i].date) !== 1 || i + 6 >= daysOut.length) continue
        const week = daysOut.slice(i, i + 7)
        const weekStart = localToUtc(week[0].date, "00:00", tz)
        const weekEnd = localToUtc(addDays(week[6].date, 1), "00:00", tz)
        const spans = week.flatMap((d) => d.spans).sort((a, b) => a.startAt - b.startAt)
        let cursor = weekStart
        let longest = 0
        for (const s of spans) { longest = Math.max(longest, s.startAt - cursor); cursor = Math.max(cursor, s.endAt) }
        longest = Math.max(longest, weekEnd - cursor)
        if (spans.length && longest < 36 * 60 * 60 * 1000) add(week[6].date, "semanal")
    }
    return warn
}

// Excepciones de varios días: dos tramos del mismo día no se pisan, y tampoco
// con el turno nocturno del día anterior (viernes 20:00–03:00 y sábado 02:00–…)
function spansOverlapAcrossDays(a, b) {
    return a.some((x) => b.some((y) => x.startAt < y.endAt && y.startAt < x.endAt))
}

module.exports = {
    YMD, HHMM, DAY_MS, isYmd, addDays, weekday, daysBetween, daysInMonth, dayRange, toMin,
    offsetMin, ymdIn, hhmmIn, todayIn, localToUtc, shiftSpan, shiftsProblem,
    buildIndex, resolveDay, specificity, legalWarnings, spansOverlapAcrossDays,
}