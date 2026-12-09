const mongoose = require("mongoose")

// ─────────────────────────────────────────────────────────────────────────────
// Horarios del personal. No se guardan calendarios día por día: se guardan
// REGLAS y el calendario se calcula al pedirlo (utils/scheduleTime). Así existen
// todos los meses futuros sin crear documentos y sin que se corran las fechas.
//
//   ScheduleRule   horario fijo por días de la semana o rango (semana, quincena,
//                  mes o fechas a medida), para todos, unos roles o unas personas
//   ScheduleDay    excepción de un día para una persona ("el 24 entra 18:00")
//   Absence        vacaciones, baja, permiso o día libre (vale para todos sus locales)
//
// Borrador y publicado: lo que se edita queda en los campos de siempre y marcado
// dirty; lo que ven los empleados y lo que cuenta para las horas es `pub`, la
// foto del último "Publicar". Borrar algo publicado lo marca removed hasta publicar.
// Todas las fechas son del local ("AAAA-MM-DD") y todo se busca con tenantId.
// ─────────────────────────────────────────────────────────────────────────────
const YMD = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/
// Quién tiene horario: el personal que trabaja en el local (el repartidor no ficha en los equipos)
const SCHEDULE_ROLES = ["encargado", "caja", "camarero", "cocina", "barra"]
const ABSENCE_TYPES = ["vacaciones", "baja", "permiso", "libre", "otro"]
const PERIODS = ["week", "fortnight", "month", "custom"]
const MAX_RULES_PER_BRANCH = 300
const oid = mongoose.Schema.Types.ObjectId
const maxItems = (n) => ({ validator: (v) => !Array.isArray(v) || v.length <= n, message: `Máximo ${n} elementos` })

const ShiftSchema = new mongoose.Schema(
    { start: { type: String, match: HHMM, required: true }, end: { type: String, match: HHMM, required: true } },
    { _id: false }
)
const WeekDaySchema = new mongoose.Schema(
    { day: { type: Number, min: 0, max: 6, required: true }, shifts: { type: [ShiftSchema], default: [], validate: maxItems(3) } },
    { _id: false }
)
const TargetSchema = new mongoose.Schema(
    {
        all:         { type: Boolean, default: false },
        roles:       { type: [{ type: String, enum: SCHEDULE_ROLES }], default: [], validate: maxItems(SCHEDULE_ROLES.length) },
        employeeIds: { type: [{ type: oid, ref: "Employee" }], default: [], validate: maxItems(200) },
    },
    { _id: false }
)
const ActorSchema = new mongoose.Schema(
    { id: { type: oid, default: null }, name: { type: String, maxlength: 80, default: "" }, role: { type: String, maxlength: 20, default: "" } },
    { _id: false }
)

// Lo que se publica de una regla (misma forma que la regla)
const RuleDataSchema = new mongoose.Schema(
    {
        kind:   { type: String, enum: ["fixed", "range"], required: true },
        period: { type: String, enum: PERIODS, default: "custom" },
        from:   { type: String, match: YMD, default: null },
        to:     { type: String, match: YMD, default: null },
        target: { type: TargetSchema, required: true },
        days:   { type: [WeekDaySchema], default: [], validate: maxItems(7) },
    },
    { _id: false }
)

const ScheduleRuleSchema = new mongoose.Schema(
    {
        tenantId: { type: oid, ref: "Tenant", required: true, immutable: true },
        branchId: { type: oid, ref: "Branch", required: true, immutable: true },
        name:     { type: String, trim: true, maxlength: 60, default: "" },

        kind:   { type: String, enum: ["fixed", "range"], required: true },
        period: { type: String, enum: PERIODS, default: "custom" },
        from:   { type: String, match: YMD, default: null },   // fijo: desde cuándo (opcional) · rango: obligatorio
        to:     { type: String, match: YMD, default: null },   // fijo: hasta cuándo (opcional) · rango: obligatorio
        target: { type: TargetSchema, required: true },
        days:   { type: [WeekDaySchema], default: [], validate: maxItems(7) },

        pub:     { type: RuleDataSchema, default: null },
        dirty:   { type: Boolean, default: true },
        removed: { type: Boolean, default: false },
        // Versión vieja que quedó cerrada hasta ayer al publicar un cambio: cuenta para
        // las horas de esos días, pero ya no se edita ni se muestra en la lista
        archived: { type: Boolean, default: false },
        publishedAt: { type: Date, default: null },

        createdBy: { type: ActorSchema, required: true, immutable: true },
        updatedBy: { type: ActorSchema, required: true },
    },
    { timestamps: true, versionKey: false }
)
ScheduleRuleSchema.index({ tenantId: 1, branchId: 1 })

const ScheduleDaySchema = new mongoose.Schema(
    {
        tenantId:   { type: oid, ref: "Tenant", required: true, immutable: true },
        branchId:   { type: oid, ref: "Branch", required: true, immutable: true },
        employeeId: { type: oid, ref: "Employee", required: true, immutable: true },
        date:       { type: String, match: YMD, required: true, immutable: true },
        shifts:     { type: [ShiftSchema], default: [], validate: maxItems(3) }, // vacío = libre ese día
        note:       { type: String, trim: true, maxlength: 120, default: "" },

        pub:     { type: new mongoose.Schema({ shifts: { type: [ShiftSchema], default: [] } }, { _id: false }), default: null },
        dirty:   { type: Boolean, default: true },
        removed: { type: Boolean, default: false },

        updatedBy: { type: ActorSchema, required: true },
    },
    { timestamps: true, versionKey: false }
)
ScheduleDaySchema.index({ tenantId: 1, branchId: 1, employeeId: 1, date: 1 }, { unique: true })
ScheduleDaySchema.index({ tenantId: 1, branchId: 1, date: 1 })

const AbsenceSchema = new mongoose.Schema(
    {
        tenantId:   { type: oid, ref: "Tenant", required: true, immutable: true },
        employeeId: { type: oid, ref: "Employee", required: true, immutable: true },
        type:       { type: String, enum: ABSENCE_TYPES, required: true },
        from:       { type: String, match: YMD, required: true },
        to:         { type: String, match: YMD, required: true },
        note:       { type: String, trim: true, maxlength: 160, default: "" },
        createdBy:  { type: ActorSchema, required: true, immutable: true },
        // No se borra: queda anulada con quién y cuándo (registro de jornada)
        removedAt:  { type: Date, default: null },
        removedBy:  { type: ActorSchema, default: null },
    },
    { timestamps: true, versionKey: false }
)
AbsenceSchema.index({ tenantId: 1, employeeId: 1, from: 1, to: 1 })

module.exports = {
    ScheduleRule: mongoose.model("ScheduleRule", ScheduleRuleSchema),
    ScheduleDay: mongoose.model("ScheduleDay", ScheduleDaySchema),
    Absence: mongoose.model("Absence", AbsenceSchema),
    SCHEDULE_ROLES, ABSENCE_TYPES, PERIODS, MAX_RULES_PER_BRANCH,
}