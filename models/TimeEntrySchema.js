const mongoose = require("mongoose")

// ─────────────────────────────────────────────────────────────────────────────
// Registro de jornada (fichajes). Art. 34.9 del Estatuto de los Trabajadores:
// hora de inicio y fin de cada jornada, guardado 4 años y a disposición del
// trabajador, sus representantes y la Inspección de Trabajo.
//
//   - La hora es SIEMPRE la del servidor al recibir el fichaje (nunca la del equipo).
//   - Una sola entrada abierta por persona: lo garantiza un índice único parcial,
//     así dos toques seguidos (o dos equipos a la vez) no abren dos jornadas.
//   - No se borra ni se pisa: una corrección agrega un registro con el valor
//     anterior, el nuevo, quién y por qué. Un fichaje de más se anula con motivo.
//   - De la ubicación se guarda la distancia al local y la precisión, no las
//     coordenadas: alcanza para probar dónde se fichó sin guardar dónde vive nadie.
// ─────────────────────────────────────────────────────────────────────────────
const YMD = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/
const RETENTION_MS = (4 * 365 + 31) * 24 * 60 * 60 * 1000 // 4 años y un mes de margen
const oid = mongoose.Schema.Types.ObjectId

const GeoSchema = new mongoose.Schema(
    { distanceM: { type: Number, min: 0, default: null }, accuracyM: { type: Number, min: 0, default: null } },
    { _id: false }
)
const ActorSchema = new mongoose.Schema(
    { id: { type: oid, default: null }, name: { type: String, maxlength: 80, default: "" }, role: { type: String, maxlength: 20, default: "" } },
    { _id: false }
)
// Revisión de una parte de la jornada (las horas cuentan hasta que el dueño las rechace):
//   early   fichó antes del inicio del turno
//   extra   siguió después del fin del turno, o trabajó un día sin turno
//   outside fichó la salida lejos del local (o con ubicación imprecisa)
//   forgot  se olvidó la salida y el sistema la cerró
// authorized = lo autorizó Caja / Encargado · approved / rejected = lo decidió el dueño (definitivo)
const DecisionSchema = new mongoose.Schema(
    {
        status: { type: String, enum: ["authorized", "approved", "rejected"], required: true },
        by:     { type: ActorSchema, required: true },
        at:     { type: Date, required: true },
        note:   { type: String, trim: true, maxlength: 200, default: "" },
    },
    { _id: false }
)
const CorrectionSchema = new mongoose.Schema(
    {
        at:      { type: Date, required: true },
        by:      { type: ActorSchema, required: true },
        inFrom:  { type: Date, default: null },
        inTo:    { type: Date, default: null },
        outFrom: { type: Date, default: null },
        outTo:   { type: Date, default: null },
        reason:  { type: String, trim: true, maxlength: 200, required: true },
    },
    { _id: false }
)

const TimeEntrySchema = new mongoose.Schema(
    {
        tenantId:     { type: oid, ref: "Tenant", required: true, immutable: true },
        branchId:     { type: oid, ref: "Branch", required: true, immutable: true },   // local donde fichó la entrada
        outBranchId:  { type: oid, ref: "Branch", default: null },
        employeeId:   { type: oid, ref: "Employee", required: true, immutable: true },
        employeeName: { type: String, maxlength: 80, required: true },                 // foto del nombre
        workDate:     { type: String, match: YMD, required: true },                    // día del local en que entró

        inAt:  { type: Date, required: true },
        outAt: { type: Date, default: null },
        inGeo:  { type: GeoSchema, default: null },
        outGeo: { type: GeoSchema, default: null },
        inDeviceId:  { type: oid, ref: "Device", default: null },
        outDeviceId: { type: oid, ref: "Device", default: null },

        // clock = fichó en un equipo · manual = lo cargó el dueño (se olvidó de fichar)
        source: { type: String, enum: ["clock", "manual"], default: "clock" },
        // Última acción que firmó en un equipo mientras estaba fichado (comanda, cobro, "listo"):
        // es la prueba de que seguía trabajando si se olvidó o fichó la salida desde lejos
        lastActivityAt: { type: Date, default: null },
        // Salida fichada lejos del local: se guarda la hora real y la que propone el sistema
        // (la última prueba de que estaba en el local, o el fin del turno si fue antes)
        outOutside:  { type: Boolean, default: false },
        systemOutAt: { type: Date, default: null },
        decisions: {
            early:   { type: DecisionSchema, default: null },
            extra:   { type: DecisionSchema, default: null },
            outside: { type: DecisionSchema, default: null },
            forgot:  { type: DecisionSchema, default: null },
        },
        // auto_closed = se olvidó la salida y el sistema la cerró: queda para revisar
        status: { type: String, enum: ["open", "closed", "auto_closed", "voided"], default: "open" },
        outSource: { type: String, enum: ["employee", "auto", "admin", null], default: null },

        corrections: { type: [CorrectionSchema], default: [], validate: { validator: (v) => v.length <= 50, message: "Demasiadas correcciones" } },
        voidedAt:     { type: Date, default: null },
        voidedBy:     { type: ActorSchema, default: null },
        voidReason:   { type: String, trim: true, maxlength: 200, default: null },
        createdBy:    { type: ActorSchema, default: null }, // solo en las cargas manuales

        expireAt: { type: Date, required: true },
    },
    { timestamps: true, versionKey: false }
)
TimeEntrySchema.index({ tenantId: 1, employeeId: 1 }, { unique: true, partialFilterExpression: { status: "open" }, name: "una_jornada_abierta" })
TimeEntrySchema.index({ tenantId: 1, branchId: 1, workDate: 1 })
TimeEntrySchema.index({ tenantId: 1, employeeId: 1, workDate: 1 })
TimeEntrySchema.index({ expireAt: 1 }, { expireAfterSeconds: 0 })

// Intentos rechazados (fuera del local o ubicación imprecisa): el dueño los ve en el resumen
const ClockRejectionSchema = new mongoose.Schema(
    {
        tenantId:   { type: oid, ref: "Tenant", required: true },
        branchId:   { type: oid, ref: "Branch", required: true },
        employeeId: { type: oid, ref: "Employee", required: true },
        deviceId:   { type: oid, ref: "Device", default: null },
        workDate:   { type: String, match: YMD, required: true },
        at:         { type: Date, required: true },
        action:     { type: String, enum: ["in", "out"], required: true },
        reason:     { type: String, enum: ["out_of_range", "inaccurate"], required: true },
        distanceM:  { type: Number, min: 0, default: null },
        accuracyM:  { type: Number, min: 0, default: null },
        expireAt:   { type: Date, required: true },
    },
    { versionKey: false }
)
ClockRejectionSchema.index({ tenantId: 1, branchId: 1, workDate: 1 })
ClockRejectionSchema.index({ expireAt: 1 }, { expireAfterSeconds: 0 })

module.exports = {
    TimeEntry: mongoose.model("TimeEntry", TimeEntrySchema),
    ClockRejection: mongoose.model("ClockRejection", ClockRejectionSchema),
    RETENTION_MS,
}