const mongoose = require("mongoose");

// ─────────────────────────────────────────────────────────────────────────────
// Cuenta de una mesa: se abre al sentar a los comensales y se cierra al cobrar.
// Una sola cuenta abierta por mesa (índice único parcial): si dos camareros
// abren la misma mesa a la vez, uno recibe 201 y el otro 409.
// Totales en la unidad mínima de la moneda; los calcula SIEMPRE el back.
// Al cerrarse queda 30 días (TTL) para consultas; lo que vale para métricas
// se copia antes a Sale, que es permanente.
// ─────────────────────────────────────────────────────────────────────────────
const PAYMENT_METHODS = ["cash", "card", "qr", "other"];
const KEEP_DAYS = 30;

const WhoSchema = new mongoose.Schema(
    { id: { type: mongoose.Schema.Types.ObjectId, ref: "Employee", required: true }, name: { type: String, maxlength: 80 } },
    { _id: false }
);

const PaymentSchema = new mongoose.Schema(
    {
        method:      { type: String, enum: PAYMENT_METHODS, required: true },
        amountCents: { type: Number, required: true, min: 1, validate: Number.isInteger },
        tipCents:    { type: Number, default: 0, min: 0, validate: Number.isInteger },
        at:          { type: Date, required: true },
        by:          { type: WhoSchema, required: true },
        clientOpId:  { type: String, required: true, maxlength: 64 },
    },
    { _id: true }
);

const TableSessionSchema = new mongoose.Schema(
    {
        tenantId:   { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, immutable: true },
        branchId:   { type: mongoose.Schema.Types.ObjectId, ref: "Branch", required: true, immutable: true },
        tableKey:   { type: String, required: true, maxlength: 24, immutable: true },
        tableLabel: { type: String, required: true, maxlength: 12 },
        floorKey:   { type: String, maxlength: 24 },
        status:     { type: String, enum: ["open", "closed", "cancelled"], default: "open" },
        guests:     { type: Number, required: true, min: 1, max: 50, validate: Number.isInteger },

        totalCents: { type: Number, default: 0, min: 0, validate: Number.isInteger },
        paidCents:  { type: Number, default: 0, min: 0, validate: Number.isInteger },
        tipCents:   { type: Number, default: 0, min: 0, validate: Number.isInteger },
        payments:   { type: [PaymentSchema], default: [] },
        // "Pidió la cuenta": la mesa espera que le cobren con este método (pinta la mesa de otro color)
        billRequest: {
            // method puede faltar: al imprimir el recibo la mesa queda "esperando cobro" sin método todavía
            type: new mongoose.Schema({
                method: { type: String, enum: [...PAYMENT_METHODS, null], default: null },
                at: Date, by: WhoSchema,
                printedAt: { type: Date, default: null },
                printCount: { type: Number, default: 0, min: 0, validate: Number.isInteger },
            }, { _id: false }),
            default: null,
        },

        // Reserva sentada en esta mesa (con o sin menú especial)
        reservationId: { type: mongoose.Schema.Types.ObjectId, ref: "Reservation", default: null },

        openedBy:  { type: WhoSchema, required: true },
        openedAt:  { type: Date, required: true },
        // Último "sigo armando la comanda" de un equipo: una mesa sin nada cargado se libera sola a los 3 min
        touchedAt: { type: Date, default: null },
        closedBy:  { type: WhoSchema, default: null },
        closedAt:  { type: Date, default: null },
        saleId:    { type: mongoose.Schema.Types.ObjectId, ref: "Sale", default: null },
        expireAt:  { type: Date, default: null }, // se fija al cerrar o cancelar
    },
    { timestamps: true, versionKey: false }
);
TableSessionSchema.index({ branchId: 1, tableKey: 1 }, { unique: true, partialFilterExpression: { status: "open" }, name: "una_cuenta_abierta_por_mesa" });
TableSessionSchema.index({ tenantId: 1, branchId: 1, status: 1 });
TableSessionSchema.index({ "payments.clientOpId": 1 }, { sparse: true });
TableSessionSchema.index({ expireAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model("TableSession", TableSessionSchema);
module.exports.PAYMENT_METHODS = PAYMENT_METHODS;
module.exports.KEEP_DAYS = KEEP_DAYS;