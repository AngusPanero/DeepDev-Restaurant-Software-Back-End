const mongoose = require("mongoose")

// ─────────────────────────────────────────────────────────────────────────────
// Conflictos del modo sin internet.
//
// Cuando un equipo trabaja sin conexión guarda lo que hace (comandas,
// anulaciones, marchas…) y lo sube al volver. Lo que al subir no encaja, o lo
// que conviene que alguien mire, queda acá para el encargado / la caja:
//
//   duplicate_offline → posible pedido doble (dos equipos mandaron lo mismo sin internet)
//   after_receipt     → se sumó una comanda después de imprimir el recibo
//   void_offline      → anulación hecha sin internet (sin clave verificada por el servidor)
//   table_merged      → la misma mesa se abrió en dos equipos sin internet (se juntó en una cuenta)
//   op_failed         → algo que no se pudo subir (mesa cerrada en el medio, plato inexistente…)
//   op_dropped        → alguien quitó algo que estaba esperando para subir
//   seq_gap           → faltan operaciones de un equipo (se borraron sus datos o se perdieron)
//
// Nada de esto se borra solo mientras está abierto: deja de contar cuando
// alguien lo marca como revisado (con su clave en la caja). Los revisados se
// borran a los 60 días.
// ─────────────────────────────────────────────────────────────────────────────
const KINDS = ["duplicate_offline", "after_receipt", "void_offline", "table_merged", "op_failed", "op_dropped", "seq_gap"]
const KEEP_RESOLVED_MS = 60 * 24 * 60 * 60 * 1000
const MAX_OPEN_PER_BRANCH = 500

const WhoSchema = new mongoose.Schema(
    { id: { type: mongoose.Schema.Types.ObjectId, ref: "Employee", default: null }, name: { type: String, maxlength: 80, default: "" } },
    { _id: false }
)

const DeviceConflictSchema = new mongoose.Schema(
    {
        tenantId:  { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, index: true },
        branchId:  { type: mongoose.Schema.Types.ObjectId, ref: "Branch", required: true },
        deviceId:  { type: mongoose.Schema.Types.ObjectId, ref: "Device", default: null },
        deviceName:{ type: String, maxlength: 60, default: "" },
        // Operación del equipo que lo originó (si hay): no se registra dos veces la misma
        clientOpId:{ type: String, maxlength: 40, default: null },
        kind:      { type: String, enum: KINDS, required: true },
        tableKey:  { type: String, maxlength: 40, default: null },
        tableLabel:{ type: String, maxlength: 40, default: null },
        summary:   { type: String, maxlength: 300, required: true },
        code:      { type: String, maxlength: 40, default: null }, // código de error del servidor, si fue un fallo
        lines:     { type: [new mongoose.Schema({ name: { type: String, maxlength: 120 }, qty: { type: Number, min: 0, max: 999 } }, { _id: false })], default: [] },
        by:        { type: WhoSchema, default: () => ({}) },
        at:        { type: Date, required: true },       // cuándo pasó en el local (hora del equipo, acotada)
        status:    { type: String, enum: ["open", "resolved"], default: "open" },
        resolvedBy:{ type: WhoSchema, default: null },
        resolvedAt:{ type: Date, default: null },
        note:      { type: String, maxlength: 200, default: "" },
        expireAt:  { type: Date, default: null },
    },
    { timestamps: true, versionKey: false }
)

DeviceConflictSchema.index({ tenantId: 1, branchId: 1, status: 1, at: -1 })
DeviceConflictSchema.index({ tenantId: 1, clientOpId: 1, kind: 1 }, { unique: true, partialFilterExpression: { clientOpId: { $type: "string" } } })
DeviceConflictSchema.index({ expireAt: 1 }, { expireAfterSeconds: 0 })

const DeviceConflict = mongoose.model("DeviceConflict", DeviceConflictSchema)

// Registra un conflicto con el local y el equipo del pedido (nunca de lo que mande el cliente).
// No frena a quien lo llama: si falla, se loguea y sigue.
async function recordConflict(req, data) {
    try {
        const open = await DeviceConflict.countDocuments({ tenantId: req.device.tenantId, branchId: req.device.branchId, status: "open" })
        if (open >= MAX_OPEN_PER_BRANCH) {
            console.warn(`Conflictos 🟠 tope de ${MAX_OPEN_PER_BRANCH} abiertos en el local ${req.device.branchId}`)
            return null
        }
        return await DeviceConflict.create({
            tenantId: req.device.tenantId, branchId: req.device.branchId,
            deviceId: req.device._id, deviceName: req.device.name || "",
            at: req.offline?.at || new Date(),
            ...data,
            summary: String(data.summary || "").slice(0, 300),
            lines: (data.lines || []).slice(0, 30).map((l) => ({ name: String(l.name || "").slice(0, 120), qty: Math.max(0, Math.min(999, Math.floor(Number(l.qty) || 0))) })),
        })
    } catch (error) {
        if (error?.code === 11000) return null // ya registrado (el equipo reintentó)
        console.error("Conflicto sin registrar 🔴", error?.message)
        return null
    }
}

module.exports = DeviceConflict
module.exports.DeviceConflict = DeviceConflict
module.exports.recordConflict = recordConflict
module.exports.KINDS = KINDS
module.exports.KEEP_RESOLVED_MS = KEEP_RESOLVED_MS