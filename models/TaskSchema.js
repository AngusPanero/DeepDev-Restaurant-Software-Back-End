const mongoose = require("mongoose")

// ─────────────────────────────────────────────────────────────────────────────
// Tareas para el personal.
//
//   Task        la tarea: título, descripción, a quién (todos, roles, personas),
//               cuándo (una vez, con o sin fecha y hora · o fija por días de la
//               semana y hora) y cómo se completa (cada uno, o la hace uno y se
//               cierra para todos).
//   TaskRecord  lo que hizo cada persona con cada aparición de la tarea: "la estoy
//               haciendo", "realizada" (firmada con su clave) y cuántas veces la
//               pospuso. Una aparición es "once" (tarea de una vez) o la fecha
//               del local ("2026-12-09") en las fijas por días.
//
// Las creates el dueño, o Caja / Encargado si el dueño lo habilitó para su local.
// Nada se borra: una tarea se archiva y sus registros quedan (vencen a los 400 días).
// ─────────────────────────────────────────────────────────────────────────────
const YMD = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/
const TASK_ROLES = ["encargado", "caja", "camarero", "cocina", "barra"]
const MAX_TASKS_PER_BRANCH = 200
const RECORD_TTL_MS = 400 * 24 * 60 * 60 * 1000
const oid = mongoose.Schema.Types.ObjectId
const maxItems = (n) => ({ validator: (v) => !Array.isArray(v) || v.length <= n, message: `Máximo ${n} elementos` })

const ActorSchema = new mongoose.Schema(
    { id: { type: oid, default: null }, name: { type: String, maxlength: 80, default: "" }, role: { type: String, maxlength: 20, default: "" } },
    { _id: false }
)

const TaskSchema = new mongoose.Schema(
    {
        tenantId: { type: oid, ref: "Tenant", required: true, immutable: true },
        branchId: { type: oid, ref: "Branch", required: true, immutable: true },
        title:       { type: String, trim: true, minlength: 2, maxlength: 80, required: true },
        description: { type: String, trim: true, maxlength: 600, default: "" },

        target: {
            all:         { type: Boolean, default: false },
            roles:       { type: [{ type: String, enum: TASK_ROLES }], default: [], validate: maxItems(TASK_ROLES.length) },
            employeeIds: { type: [{ type: oid, ref: "Employee" }], default: [], validate: maxItems(200) },
        },
        // each = cada persona la marca · one = la hace uno y se cierra para todos
        completion: { type: String, enum: ["each", "one"], default: "each" },

        schedule: {
            kind: { type: String, enum: ["once", "weekly"], default: "once" },
            // once: fecha y hora opcionales (sin fecha = aparece al entrar al equipo, ya)
            date: { type: String, match: YMD, default: null },
            // hora opcional (sin hora = aparece al entrar al equipo ese día)
            time: { type: String, match: HHMM, default: null },
            // weekly: días de la semana (0 = domingo) y desde / hasta cuándo
            days: { type: [{ type: Number, min: 0, max: 6 }], default: [], validate: maxItems(7) },
            from: { type: String, match: YMD, default: null },
            to:   { type: String, match: YMD, default: null },
        },

        active:     { type: Boolean, default: true },
        archivedAt: { type: Date, default: null },
        createdBy:  { type: ActorSchema, required: true, immutable: true },
        updatedBy:  { type: ActorSchema, required: true },
    },
    { timestamps: true, versionKey: false }
)
TaskSchema.index({ tenantId: 1, branchId: 1, active: 1 })

const TaskRecordSchema = new mongoose.Schema(
    {
        tenantId:   { type: oid, ref: "Tenant", required: true, immutable: true },
        branchId:   { type: oid, ref: "Branch", required: true, immutable: true },
        taskId:     { type: oid, ref: "Task", required: true, immutable: true },
        occurrence: { type: String, required: true, maxlength: 10, immutable: true }, // "once" o AAAA-MM-DD
        employeeId: { type: oid, ref: "Employee", required: true, immutable: true },
        employeeName: { type: String, maxlength: 80, default: "" },

        doingAt: { type: Date, default: null },
        doneAt:  { type: Date, default: null },
        // Posponer: vuelve a aparecer a la media hora; se cuentan todas las veces
        snoozeUntil: { type: Date, default: null },
        snoozeCount: { type: Number, default: 0, min: 0 },
        snoozes:     { type: [Date], default: [], validate: maxItems(100) },

        expireAt: { type: Date, required: true },
    },
    { timestamps: true, versionKey: false }
)
TaskRecordSchema.index({ taskId: 1, occurrence: 1, employeeId: 1 }, { unique: true })
TaskRecordSchema.index({ tenantId: 1, branchId: 1, occurrence: 1 })
TaskRecordSchema.index({ expireAt: 1 }, { expireAfterSeconds: 0 })

module.exports = {
    Task: mongoose.model("Task", TaskSchema),
    TaskRecord: mongoose.model("TaskRecord", TaskRecordSchema),
    TASK_ROLES, MAX_TASKS_PER_BRANCH, RECORD_TTL_MS,
}