// ─────────────────────────────────────────────────────────────────────────────
// Tareas del personal.
//
// Quién hace qué (todo se vuelve a validar acá; la interfaz solo muestra):
//   Dueño (/admin, su clave de firma): elige si Caja / Encargado crean tareas y en
//     qué locales; crea, edita y archiva tareas; ve quién las hizo, quién no y
//     cuántas veces las pospuso (historial hasta 400 días).
//   Caja / Encargado (equipo del local, su clave), si el dueño lo habilitó para
//     ESE local: lo mismo para su local, con historial de 30 días.
//   Empleado (equipo del local): le aparece la hoja con sus tareas al entrar o
//     cuando llega la hora; marca "la estoy haciendo" (un toque), "realizada"
//     (con su clave) o pospone media hora (se cuenta cada vez).
//
// La hora y la fecha son siempre las del servidor en la zona del local. El
// empleado solo puede actuar sobre la aparición vigente de una tarea que le toca.
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const mongoose = require("mongoose")
const { z } = require("zod")
const taskRouter = express.Router()

const Tenant = require("../models/TenantSchema")
const Branch = require("../models/BranchSchema")
const Employee = require("../models/EmployeeSchema")
const { Task, TaskRecord, TASK_ROLES, MAX_TASKS_PER_BRANCH, RECORD_TTL_MS } = require("../models/TaskSchema")
const T = require("../utils/scheduleTime")
const { ownerGuards, ownerSign, validId } = require("../middleware/ownerGuard")
const { audit } = require("../middleware/requireSignature")
const { deviceAuth, requireStaff, deviceLimiter, checkEmployeePin } = require("./deviceRouter")
const { objectId, badRequest, OBJECT_ID } = require("../utils/validators")
const { EMPLOYEE_PIN_REGEX } = require("../utils/signPin")

const SNOOZE_MS = 30 * 60 * 1000
const MANAGER_ROLES = ["caja", "encargado", "admin"]
const OWNER_HISTORY_DAYS = 400
const MANAGER_HISTORY_DAYS = 30

const oid = (v) => new mongoose.Types.ObjectId(String(v))
const bad = (res) => res.status(400).json({ code: "VALIDATION_ERROR" })
const fail = (res, where, error) => {
    console.error(`${where} 🔴`, error?.message)
    if (!res.headersSent) res.status(500).json({ code: "INTERNAL_ERROR" })
}
const send = (res, r) => res.status(r.status).json(r.body)
const noCtrl = (v) => !/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(v) // permite saltos de línea en la descripción

// ═════════════════════════════════════════════════════════════════════════════
//  Configuración
// ═════════════════════════════════════════════════════════════════════════════
async function loadTaskSettings(tenantId) {
    const t = await Tenant.findOne({ _id: tenantId, status: "active" }).select("tasks").lean()
    const s = t?.tasks || {}
    return {
        managers: s.managers === "admin_encargado" ? "admin_encargado" : "admin",
        managerBranchIds: (s.managerBranchIds || []).map(String),
        updatedAt: s.updatedAt || null,
    }
}

// ═════════════════════════════════════════════════════════════════════════════
//  Cuándo aparece una tarea
// ═════════════════════════════════════════════════════════════════════════════
// Aparición vigente ahora (o null):
//   once   desde su fecha y hora (sin fecha: desde que se creó). Queda hasta que se haga.
//   weekly hoy, si hoy es uno de sus días y está dentro de desde / hasta, desde su hora
//          (sin hora: desde que empieza el día). Si no se hizo, al otro día ya no aparece
//          y queda como "no realizada".
function currentOccurrence(task, tz, now = Date.now()) {
    const s = task.schedule || {}
    if (s.kind !== "weekly") {
        const dueAt = s.date ? T.localToUtc(s.date, s.time || "00:00", tz) : new Date(task.createdAt).getTime()
        return now >= dueAt ? { occurrence: "once", dueAt } : null
    }
    const today = T.ymdIn(tz, now)
    if (!(s.days || []).includes(T.weekday(today))) return null
    if (s.from && today < s.from) return null
    if (s.to && today > s.to) return null
    const dueAt = T.localToUtc(today, s.time || "00:00", tz)
    return now >= dueAt ? { occurrence: today, dueAt } : null
}
// Aparición de un día puntual (para el historial)
function occurrenceOn(task, date, tz) {
    const s = task.schedule || {}
    if (s.kind !== "weekly") {
        const dueAt = s.date ? T.localToUtc(s.date, s.time || "00:00", tz) : new Date(task.createdAt).getTime()
        const dueDay = T.ymdIn(tz, dueAt)
        // Se muestra el día en que vence (o, si no tiene fecha, el día en que se creó)
        return dueDay === date ? { occurrence: "once", dueAt } : null
    }
    if (!(s.days || []).includes(T.weekday(date))) return null
    if (s.from && date < s.from) return null
    if (s.to && date > s.to) return null
    return { occurrence: date, dueAt: T.localToUtc(date, s.time || "00:00", tz) }
}
const targets = (task, emp) =>
    !!task.target?.all || (task.target?.roles || []).includes(emp.role) || (task.target?.employeeIds || []).some((id) => String(id) === String(emp.id))

const taskOut = (t) => ({
    id: String(t._id), title: t.title, description: t.description || "", completion: t.completion,
    target: { all: !!t.target?.all, roles: t.target?.roles || [], employeeIds: (t.target?.employeeIds || []).map(String) },
    schedule: {
        kind: t.schedule?.kind || "once", date: t.schedule?.date || null, time: t.schedule?.time || null,
        days: t.schedule?.days || [], from: t.schedule?.from || null, to: t.schedule?.to || null,
    },
    active: t.active !== false, createdBy: t.createdBy?.name || "", updatedBy: t.updatedBy?.name || "", updatedAt: t.updatedAt,
})

// ═════════════════════════════════════════════════════════════════════════════
//  Empleado: sus tareas pendientes
// ═════════════════════════════════════════════════════════════════════════════
async function pendingFor(scope, emp) {
    const now = Date.now()
    const tasks = await Task.find({ tenantId: scope.tenantId, branchId: scope.branchId, active: true }).limit(MAX_TASKS_PER_BRANCH).lean()
    const mine = []
    for (const t of tasks) {
        if (!targets(t, emp)) continue
        const occ = currentOccurrence(t, scope.tz, now)
        if (occ) mine.push({ t, ...occ })
    }
    if (!mine.length) return []
    const records = await TaskRecord.find({
        tenantId: scope.tenantId, taskId: { $in: mine.map((m) => m.t._id) }, occurrence: { $in: [...new Set(mine.map((m) => m.occurrence))] },
    }).select("taskId occurrence employeeId employeeName doingAt doneAt snoozeUntil snoozeCount").limit(10000).lean()
    const out = []
    for (const m of mine) {
        const recs = records.filter((r) => String(r.taskId) === String(m.t._id) && r.occurrence === m.occurrence)
        const my = recs.find((r) => String(r.employeeId) === String(emp.id))
        if (my?.doneAt) continue
        const others = recs.filter((r) => String(r.employeeId) !== String(emp.id))
        if (m.t.completion === "one" && others.some((r) => r.doneAt)) continue
        const othersDoing = m.t.completion === "one" ? others.filter((r) => r.doingAt).map((r) => r.employeeName) : []
        const snoozed = my?.snoozeUntil && new Date(my.snoozeUntil).getTime() > now
        out.push({
            id: String(m.t._id), title: m.t.title, description: m.t.description || "", completion: m.t.completion,
            occurrence: m.occurrence, dueAt: new Date(m.dueAt), time: m.t.schedule?.time || null,
            doing: !!my?.doingAt, doingBy: othersDoing, snoozeCount: my?.snoozeCount || 0, snoozedUntil: snoozed ? my.snoozeUntil : null,
            // La hoja se abre sola con las que no están pospuestas, ni en curso (propia o de otro)
            popup: !snoozed && !my?.doingAt && !othersDoing.length,
        })
    }
    return out.sort((a, b) => new Date(a.dueAt) - new Date(b.dueAt))
}

const staffScope = (req) => ({ tenantId: req.device.tenantId, branchId: String(req.device.branchId), tz: req.branch.timezone })
const staffEmp = (req) => ({ id: req.staff.id, role: req.staff.role })

taskRouter.get("/device/tasks/pending", deviceLimiter, deviceAuth, requireStaff(TASK_ROLES), async (req, res) => {
    try {
        res.set("Cache-Control", "no-store")
        return res.status(200).json({ now: new Date(), tasks: await pendingFor(staffScope(req), staffEmp(req)) })
    } catch (error) { return fail(res, "Tasks pending", error) }
})

// La tarea tiene que tocarle, estar vigente AHORA y ser esa aparición (no una vieja ni una futura)
const actionIn = z.strictObject({ occurrence: z.string().max(10) })
const doneIn = z.strictObject({ occurrence: z.string().max(10), pin: z.string().regex(EMPLOYEE_PIN_REGEX) })
const validTask = (req, res, next) => (OBJECT_ID.test(req.params.taskId || "") ? next() : res.status(404).json({ code: "NOT_FOUND" }))

async function resolveForStaff(req, occurrence) {
    const scope = staffScope(req)
    const task = await Task.findOne({ _id: req.params.taskId, tenantId: scope.tenantId, branchId: scope.branchId, active: true }).lean()
    if (!task || !targets(task, staffEmp(req))) return { error: { status: 404, body: { code: "NOT_FOUND" } } }
    const occ = currentOccurrence(task, scope.tz)
    if (!occ || occ.occurrence !== occurrence) return { error: { status: 409, body: { code: "TASK_NOT_DUE" } } }
    if (task.completion === "one") {
        const done = await TaskRecord.findOne({ taskId: task._id, occurrence, doneAt: { $ne: null } }).select("employeeName").lean()
        if (done) return { error: { status: 409, body: { code: "TASK_ALREADY_DONE", by: done.employeeName } } }
    }
    return { task, scope }
}
// Registro de esta persona para esta aparición (se crea la primera vez)
async function upsertRecord(req, task, occurrence, update) {
    const filter = { taskId: task._id, occurrence, employeeId: oid(req.staff.id) }
    const insert = { tenantId: task.tenantId, branchId: task.branchId, employeeName: req.staff.name, expireAt: new Date(Date.now() + RECORD_TTL_MS) }
    for (let i = 0; i < 2; i++) {
        try {
            return await TaskRecord.findOneAndUpdate({ ...filter, doneAt: null }, { ...update, $setOnInsert: insert }, { upsert: true, returnDocument: "after" }).lean()
        } catch (error) {
            // Ya estaba realizada (el filtro doneAt: null no coincide y el alta choca con el índice único)
            if (error?.code !== 11000) throw error
            const cur = await TaskRecord.findOne(filter).select("doneAt").lean()
            if (cur?.doneAt) return null
        }
    }
    return null
}

taskRouter.post("/device/tasks/:taskId/doing", deviceLimiter, deviceAuth, requireStaff(TASK_ROLES), validTask, async (req, res) => {
    const parsed = actionIn.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const r = await resolveForStaff(req, parsed.data.occurrence)
        if (r.error) return send(res, r.error)
        const rec = await upsertRecord(req, r.task, parsed.data.occurrence, { $set: { doingAt: new Date(), snoozeUntil: null } })
        if (!rec) return res.status(409).json({ code: "TASK_ALREADY_DONE" })
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Task doing", error) }
})

taskRouter.post("/device/tasks/:taskId/snooze", deviceLimiter, deviceAuth, requireStaff(TASK_ROLES), validTask, async (req, res) => {
    const parsed = actionIn.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const r = await resolveForStaff(req, parsed.data.occurrence)
        if (r.error) return send(res, r.error)
        const now = new Date()
        const rec = await upsertRecord(req, r.task, parsed.data.occurrence, {
            $set: { snoozeUntil: new Date(now.getTime() + SNOOZE_MS) }, $inc: { snoozeCount: 1 }, $push: { snoozes: { $each: [now], $slice: -100 } },
        })
        if (!rec) return res.status(409).json({ code: "TASK_ALREADY_DONE" })
        return res.status(200).json({ ok: true, until: rec.snoozeUntil, count: rec.snoozeCount })
    } catch (error) { return fail(res, "Task snooze", error) }
})

// Realizada: con la clave de quien está en el equipo (queda firmada)
taskRouter.post("/device/tasks/:taskId/done", deviceLimiter, deviceAuth, requireStaff(TASK_ROLES), validTask, async (req, res) => {
    const parsed = doneIn.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const check = await checkEmployeePin(req.staff.id, req.device.tenantId, parsed.data.pin)
        if (!check.ok) return res.status(check.status).json(check.body)
        const r = await resolveForStaff(req, parsed.data.occurrence)
        if (r.error) return send(res, r.error)
        const rec = await upsertRecord(req, r.task, parsed.data.occurrence, { $set: { doneAt: new Date(), snoozeUntil: null } })
        if (!rec) return res.status(409).json({ code: "TASK_ALREADY_DONE" })
        console.info(`Tarea realizada · ${r.task.title} · ${req.staff.name} · equipo ${req.device.name}`)
        return res.status(200).json({ ok: true })
    } catch (error) { return fail(res, "Task done", error) }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Gestión (dueño y Caja / Encargado habilitado)
// ═════════════════════════════════════════════════════════════════════════════
const ymd = z.string().refine(T.isYmd, "Fecha inválida")
const taskIn = z.strictObject({
    title: z.string().trim().min(2).max(80).refine(noCtrl, "Caracteres inválidos"),
    description: z.string().trim().max(600).refine(noCtrl, "Caracteres inválidos").optional(),
    target: z.strictObject({
        all: z.boolean().optional(),
        roles: z.array(z.enum(TASK_ROLES)).max(TASK_ROLES.length).optional(),
        employeeIds: z.array(objectId).max(200).optional(),
    }),
    completion: z.enum(["each", "one"]),
    schedule: z.strictObject({
        kind: z.enum(["once", "weekly"]),
        date: ymd.nullable().optional(),
        time: z.string().regex(T.HHMM).nullable().optional(),
        days: z.array(z.number().int().min(0).max(6)).max(7).optional(),
        from: ymd.nullable().optional(),
        to: ymd.nullable().optional(),
    }),
})
    .refine((v) => v.target.all || (v.target.roles || []).length || (v.target.employeeIds || []).length, "Elegí a quién va")
    .refine((v) => v.schedule.kind !== "weekly" || (v.schedule.days || []).length > 0, "Elegí al menos un día")
    .refine((v) => new Set(v.schedule.days || []).size === (v.schedule.days || []).length, "Día repetido")
    .refine((v) => !v.schedule.from || !v.schedule.to || v.schedule.from <= v.schedule.to, "Desde es posterior a hasta")

async function staffOfBranch(scope, ids) {
    const unique = [...new Set(ids.map(String))]
    if (!unique.length) return true
    const n = await Employee.countDocuments({ _id: { $in: unique.map(oid) }, tenantId: scope.tenantId, active: true, role: { $in: TASK_ROLES }, branchIds: scope.branchId })
    return n === unique.length
}
const scheduleFrom = (scope, s) => {
    const today = T.todayIn(scope.tz)
    return s.kind === "weekly"
        ? { kind: "weekly", date: null, time: s.time || null, days: [...new Set(s.days)].sort(), from: s.from || today, to: s.to || null }
        : { kind: "once", date: s.date || null, time: s.date ? s.time || null : null, days: [], from: null, to: null }
}
const taskData = (scope, d) => ({
    title: d.title, description: d.description || "", completion: d.completion,
    target: { all: !!d.target.all, roles: d.target.all ? [] : d.target.roles || [], employeeIds: d.target.all ? [] : (d.target.employeeIds || []).map(oid) },
    schedule: scheduleFrom(scope, d.schedule),
})

async function createTask(scope, d) {
    if (!(await staffOfBranch(scope, d.target.employeeIds || []))) return { status: 400, body: { code: "INVALID_EMPLOYEES" } }
    const count = await Task.countDocuments({ tenantId: scope.tenantId, branchId: scope.branchId, active: true })
    if (count >= MAX_TASKS_PER_BRANCH) return { status: 409, body: { code: "TASK_LIMIT", max: MAX_TASKS_PER_BRANCH } }
    const doc = await Task.create({ tenantId: scope.tenantId, branchId: scope.branchId, ...taskData(scope, d), createdBy: scope.actor, updatedBy: scope.actor })
    return { status: 201, body: { task: taskOut(doc.toObject ? doc.toObject() : doc) } }
}
async function updateTask(scope, taskId, d) {
    if (!(await staffOfBranch(scope, d.target.employeeIds || []))) return { status: 400, body: { code: "INVALID_EMPLOYEES" } }
    const doc = await Task.findOneAndUpdate(
        { _id: taskId, tenantId: scope.tenantId, branchId: scope.branchId, active: true },
        { $set: { ...taskData(scope, d), updatedBy: scope.actor } },
        { returnDocument: "after", runValidators: true }
    ).lean()
    return doc ? { status: 200, body: { task: taskOut(doc) } } : { status: 404, body: { code: "NOT_FOUND" } }
}
async function archiveTask(scope, taskId) {
    const r = await Task.updateOne({ _id: taskId, tenantId: scope.tenantId, branchId: scope.branchId, active: true }, { $set: { active: false, archivedAt: new Date(), updatedBy: scope.actor } })
    return r.matchedCount ? { status: 200, body: { ok: true } } : { status: 404, body: { code: "NOT_FOUND" } }
}

// Tablero de un día: cada tarea que tocaba ese día y qué hizo cada persona
async function board(scope, date) {
    const today = T.todayIn(scope.tz)
    const now = Date.now()
    const dayStart = T.localToUtc(date, "00:00", scope.tz)
    const [tasks, staff] = await Promise.all([
        // Las activas y las archivadas después de ese día (para que el historial no pierda tareas)
        Task.find({ tenantId: scope.tenantId, branchId: scope.branchId, $or: [{ active: true }, { archivedAt: { $gte: new Date(dayStart) } }] }).limit(MAX_TASKS_PER_BRANCH * 3).lean(),
        Employee.find({ tenantId: scope.tenantId, active: true, role: { $in: TASK_ROLES }, branchIds: scope.branchId }).select("name role").sort({ role: 1, name: 1 }).limit(300).lean(),
    ])
    const items = []
    for (const t of tasks) {
        if (new Date(t.createdAt).getTime() > T.localToUtc(T.addDays(date, 1), "00:00", scope.tz)) continue
        const occ = occurrenceOn(t, date, scope.tz)
        if (occ) items.push({ t, ...occ })
    }
    const records = items.length ? await TaskRecord.find({
        tenantId: scope.tenantId, taskId: { $in: items.map((i) => i.t._id) }, occurrence: { $in: [...new Set(items.map((i) => i.occurrence))] },
    }).limit(20000).lean() : []
    const out = items.map(({ t, occurrence, dueAt }) => {
        const recs = records.filter((r) => String(r.taskId) === String(t._id) && r.occurrence === occurrence)
        const doneRec = recs.find((r) => r.doneAt)
        const people = staff.filter((e) => targets(t, { id: String(e._id), role: e.role }))
        const rows = people.map((e) => {
            const r = recs.find((x) => String(x.employeeId) === String(e._id))
            let status
            if (r?.doneAt) status = "done"
            else if (t.completion === "one" && doneRec) status = "done_by_other"
            else if (now < dueAt) status = "scheduled"
            else if (occurrence !== "once" && occurrence < today) status = "missed"
            else if (r?.doingAt) status = "doing"
            else status = "pending"
            return {
                employeeId: String(e._id), name: e.name, role: e.role, status,
                doingAt: r?.doingAt || null, doneAt: r?.doneAt || null, snoozeCount: r?.snoozeCount || 0,
            }
        })
        return { ...taskOut(t), occurrence, dueAt: new Date(dueAt), doneBy: doneRec ? { name: doneRec.employeeName, at: doneRec.doneAt } : null, rows }
    }).sort((a, b) => new Date(a.dueAt) - new Date(b.dueAt))
    const list = tasks.filter((t) => t.active).map(taskOut)
    return { today, date, timezone: scope.tz, board: out, tasks: list, employees: staff.map((e) => ({ id: String(e._id), name: e.name, role: e.role })) }
}

// ── Panel del dueño ──────────────────────────────────────────────────────────
const settingsIn = z.strictObject({ managers: z.enum(["admin", "admin_encargado"]), managerBranchIds: z.array(objectId).max(20) })

taskRouter.get("/admin/tasks/settings", ...ownerGuards, async (req, res) => {
    try {
        const [settings, branches] = await Promise.all([
            loadTaskSettings(req.tenant.tenantId),
            Branch.find({ tenantId: req.tenant.tenantId, status: "active" }).select("name timezone").sort({ name: 1 }).lean(),
        ])
        return res.status(200).json({ settings, branches: branches.map((b) => ({ id: String(b._id), name: b.name, timezone: b.timezone, today: T.todayIn(b.timezone) })) })
    } catch (error) { return fail(res, "Tasks settings", error) }
})

taskRouter.put("/admin/tasks/settings", ...ownerGuards, ownerSign("tareas"), async (req, res) => {
    const parsed = settingsIn.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    try {
        const ids = parsed.data.managers === "admin_encargado" ? [...new Set(parsed.data.managerBranchIds)] : []
        if (ids.length) {
            const n = await Branch.countDocuments({ _id: { $in: ids.map(oid) }, tenantId: req.tenant.tenantId, status: "active" })
            if (n !== ids.length) return res.status(400).json({ code: "INVALID_BRANCHES" })
        }
        await Tenant.updateOne({ _id: req.tenant.tenantId }, { $set: { tasks: { managers: parsed.data.managers, managerBranchIds: ids.map(oid), updatedAt: new Date() } } }, { runValidators: true })
        await audit(req, "tareas", "ok", `tareas: gestiona ${parsed.data.managers} (${ids.length} locales)`)
        return res.status(200).json({ settings: await loadTaskSettings(req.tenant.tenantId) })
    } catch (error) { return fail(res, "Tasks settings save", error) }
})

const ownerBranch = async (req, res, next) => {
    try {
        const branch = await Branch.findOne({ _id: req.params.branchId, tenantId: req.tenant.tenantId, status: "active" }).select("name timezone").lean()
        if (!branch) return res.status(404).json({ code: "NOT_FOUND" })
        req.scope = {
            tenantId: req.tenant.tenantId, branchId: String(branch._id), tz: branch.timezone, branchName: branch.name,
            actor: { id: req.owner.empId, name: req.owner.name, role: "admin" }, isOwner: true,
        }
        next()
    } catch (error) { return fail(res, "Tasks ownerBranch", error) }
}
const ownerB = [...ownerGuards, validId("branchId"), ownerBranch]
// Fecha del historial: válida, no futura y dentro del máximo de días
const historyDate = (req, maxDays) => {
    const date = req.query.date
    const today = T.todayIn(req.scope.tz)
    return T.isYmd(date) && date <= T.addDays(today, 31) && T.daysBetween(date, today) <= maxDays ? date : null
}
const ownerWrite = (fn, label) => async (req, res) => {
    try {
        const out = await fn(req)
        if (out.status < 300) await audit(req, "tareas", "ok", `${label} · ${req.scope.branchName}`)
        return send(res, out)
    } catch (error) { return fail(res, `Tasks ${label}`, error) }
}
const withBody = (fn) => async (req) => {
    const p = taskIn.safeParse(req.body)
    return p.success ? fn(req, p.data) : { status: 400, body: { code: "VALIDATION_ERROR", fields: p.error.issues.slice(0, 10).map((i) => ({ path: i.path.join("."), message: i.message })) } }
}

taskRouter.get("/admin/tasks/:branchId/board", ...ownerB, async (req, res) => {
    const date = historyDate(req, OWNER_HISTORY_DAYS)
    if (!date) return bad(res)
    try { return res.status(200).json(await board(req.scope, date)) } catch (error) { return fail(res, "Tasks board", error) }
})
taskRouter.post("/admin/tasks/:branchId", ...ownerB, ownerSign("tareas"), ownerWrite(withBody((req, d) => createTask(req.scope, d)), "tarea nueva"))
taskRouter.post("/admin/tasks/:branchId/:taskId", ...ownerB, validTask, ownerSign("tareas"), ownerWrite(withBody((req, d) => updateTask(req.scope, req.params.taskId, d)), "tarea editada"))
taskRouter.post("/admin/tasks/:branchId/:taskId/archive", ...ownerB, validTask, ownerSign("tareas"), ownerWrite((req) => archiveTask(req.scope, req.params.taskId), "tarea archivada"))

// ── Caja / Encargado desde el equipo ─────────────────────────────────────────
const deviceManager = async (req, res, next) => {
    try {
        const settings = await loadTaskSettings(req.device.tenantId)
        const isOwner = req.staff.role === "admin"
        if (!isOwner && !(settings.managers === "admin_encargado" && settings.managerBranchIds.includes(String(req.device.branchId)))) {
            return res.status(403).json({ code: "FORBIDDEN" })
        }
        req.scope = {
            tenantId: req.device.tenantId, branchId: String(req.device.branchId), tz: req.branch.timezone, branchName: req.branch.name,
            actor: { id: oid(req.staff.id), name: req.staff.name, role: req.staff.role }, isOwner,
        }
        next()
    } catch (error) { return fail(res, "Tasks deviceManager", error) }
}
const mgr = [deviceLimiter, deviceAuth, requireStaff(MANAGER_ROLES), deviceManager]
const managerWrite = (fn, label) => async (req, res) => {
    if (req.offline) return res.status(409).json({ code: "NEEDS_INTERNET" })
    const { pin, ...body } = req.body || {}
    if (typeof pin !== "string" || !EMPLOYEE_PIN_REGEX.test(pin)) return bad(res)
    req.body = body
    try {
        const check = await checkEmployeePin(req.staff.id, req.device.tenantId, pin)
        if (!check.ok) return res.status(check.status).json(check.body)
        const out = await fn(req)
        if (out.status < 300) console.info(`Tareas · ${label} · por ${req.staff.name} (${req.staff.role}) · equipo ${req.device.name}`)
        return send(res, out)
    } catch (error) { return fail(res, `Device tasks ${label}`, error) }
}

taskRouter.get("/device/tasks/board", ...mgr, async (req, res) => {
    const date = historyDate(req, req.scope.isOwner ? OWNER_HISTORY_DAYS : MANAGER_HISTORY_DAYS)
    if (!date) return bad(res)
    try { return res.status(200).json(await board(req.scope, date)) } catch (error) { return fail(res, "Device tasks board", error) }
})
taskRouter.post("/device/tasks/manage", ...mgr, managerWrite(withBody((req, d) => createTask(req.scope, d)), "tarea nueva"))
taskRouter.post("/device/tasks/manage/:taskId", ...mgr, validTask, managerWrite(withBody((req, d) => updateTask(req.scope, req.params.taskId, d)), "tarea editada"))
taskRouter.post("/device/tasks/manage/:taskId/archive", ...mgr, validTask, managerWrite((req) => archiveTask(req.scope, req.params.taskId), "tarea archivada"))

module.exports = taskRouter
module.exports.loadTaskSettings = loadTaskSettings
module.exports.currentOccurrence = currentOccurrence