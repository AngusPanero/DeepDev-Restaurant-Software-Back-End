const mongoose = require("mongoose");

// ─────────────────────────────────────────────────────────────────────────────
// Registro PERMANENTE de cada cobro (para métricas, caja y auditoría).
//
// Un documento por cobro, sea cual sea la forma de pago:
//   cash  → efectivo (lo registra el empleado con su clave)
//   card  → tarjeta en el DATÁFONO PROPIO del local (no pasa por Stripe: el
//           empleado lo registra cuando el datáfono aprobó; puede anotar la
//           referencia de la operación)
//   qr    → QR / link de Stripe Checkout: el cliente paga en su celular. El
//           estado lo confirma SOLO el webhook firmado de Stripe (o el servidor
//           preguntándole a Stripe), nunca el equipo.
//   other → otra forma (vale, transferencia…)
//
// Estados: pending (QR esperando pago) → succeeded | failed | expired |
// cancelled. review = Stripe cobró pero algo no cuadra (monto, mesa cerrada):
// se devuelve solo y queda registrado para revisar.
//
// Devoluciones: parciales o totales, cada una con su estado (las de Stripe
// las confirma el webhook; las de efectivo y datáfono se registran al hacerlas).
// "Anular" un cobro ya hecho = devolución total con motivo "anulación".
//
// Montos en la unidad mínima de la moneda, calculados SIEMPRE en el back.
// Sin TTL: es la fuente de las métricas de cobros.
// ─────────────────────────────────────────────────────────────────────────────
const METHODS = ["cash", "card", "qr", "other"];
const STATUSES = ["pending", "succeeded", "failed", "expired", "cancelled", "review"];
const REFUND_REASONS = ["cliente", "error", "duplicado", "anulacion", "producto", "otro"];
const REFUND_STATUSES = ["pending", "succeeded", "failed", "cancelled"];
const MAX_EVENTS = 60;

const WhoSchema = new mongoose.Schema(
    { id: { type: mongoose.Schema.Types.ObjectId, ref: "Employee", default: null }, name: { type: String, maxlength: 80 } },
    { _id: false }
);

const RefundSchema = new mongoose.Schema(
    {
        amountCents:    { type: Number, required: true, min: 1, validate: Number.isInteger },
        // Cuánto de la devolución sale de la propina (se descuenta primero del importe, después de la propina)
        tipPartCents:   { type: Number, default: 0, min: 0, validate: Number.isInteger },
        reason:         { type: String, enum: REFUND_REASONS, required: true },
        note:           { type: String, trim: true, maxlength: 200, default: "" },
        status:         { type: String, enum: REFUND_STATUSES, required: true },
        stripeRefundId: { type: String, maxlength: 80, default: null },
        error:          { type: String, maxlength: 200, default: null },
        by:             { type: WhoSchema, required: true },
        at:             { type: Date, required: true },
        doneAt:         { type: Date, default: null },
        clientOpId:     { type: String, maxlength: 64, required: true },
        applied:        { type: Boolean, default: false }, // ya descontada de la mesa o de la venta
    },
    { _id: true }
);

const EventSchema = new mongoose.Schema(
    { type: { type: String, maxlength: 60 }, at: { type: Date, default: Date.now }, note: { type: String, maxlength: 240 } },
    { _id: false }
);

const PaymentSchema = new mongoose.Schema(
    {
        tenantId:   { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, immutable: true },
        branchId:   { type: mongoose.Schema.Types.ObjectId, ref: "Branch", required: true, immutable: true },
        sessionId:  { type: mongoose.Schema.Types.ObjectId, ref: "TableSession", required: true, immutable: true },
        saleId:     { type: mongoose.Schema.Types.ObjectId, ref: "Sale", default: null },
        channel:    { type: String, enum: ["sala", "retiro", "delivery"], default: "sala" },
        tableKey:   { type: String, maxlength: 24 },
        tableLabel: { type: String, maxlength: 12 },

        method:     { type: String, enum: METHODS, required: true, immutable: true },
        provider:   { type: String, enum: ["manual", "stripe"], required: true, immutable: true },
        status:     { type: String, enum: STATUSES, required: true },
        currency:   { type: String, enum: ["EUR", "CHF", "ARS"], required: true, immutable: true },
        amountCents: { type: Number, required: true, min: 1, validate: Number.isInteger, immutable: true },
        tipCents:    { type: Number, default: 0, min: 0, validate: Number.isInteger, immutable: true },
        // Devuelto (confirmado + en curso): nunca más que importe + propina
        refundedCents:    { type: Number, default: 0, min: 0, validate: Number.isInteger },
        refundedTipCents: { type: Number, default: 0, min: 0, validate: Number.isInteger },
        refunds:    { type: [RefundSchema], default: [] },
        reference:  { type: String, trim: true, maxlength: 40, default: "" }, // nº de operación del datáfono

        stripe: {
            checkoutSessionId: { type: String, maxlength: 80, default: null },
            paymentIntentId:   { type: String, maxlength: 80, default: null },
            url:               { type: String, maxlength: 600, default: null }, // link del QR (solo mientras está pendiente)
            expiresAt:         { type: Date, default: null },
            livemode:          { type: Boolean, default: null },
            lastError:         { type: String, maxlength: 200, default: null },
            failedAttempts:    { type: Number, default: 0, min: 0 },
            disputed:          { type: Boolean, default: false },
            syncedAt:          { type: Date, default: null }, // última vez que se le preguntó a Stripe
            via:               { type: String, enum: ["qr", "email"], default: "qr" }, // QR en el local o enlace por mail
            emailSends:        { type: Number, default: 0, min: 0, max: 5 },           // cuántas veces se mandó el enlace
            emailedAt:         { type: Date, default: null },
        },

        applied:          { type: Boolean, default: false }, // ya sumado a la cuenta de la mesa
        // QR pendiente: su importe está reservado en la mesa (pendingCents) para que nadie cobre de más
        reserved:         { type: Boolean, default: false },
        sessionPaymentId: { type: mongoose.Schema.Types.ObjectId, default: null }, // renglón en TableSession.payments
        clientOpId: { type: String, required: true, maxlength: 64, immutable: true },
        createdBy:  { type: WhoSchema, required: true },
        deviceId:   { type: mongoose.Schema.Types.ObjectId, ref: "Device", default: null },
        paidAt:     { type: Date, default: null },
        // Historia (append-only, acotada): cada cambio de estado y cada evento de Stripe
        events:     { type: [EventSchema], default: [] },
    },
    { timestamps: true, versionKey: false }
);
PaymentSchema.index({ tenantId: 1, clientOpId: 1 }, { unique: true, name: "un_cobro_por_operacion" });
PaymentSchema.index({ "stripe.checkoutSessionId": 1 }, { unique: true, partialFilterExpression: { "stripe.checkoutSessionId": { $type: "string" } } });
PaymentSchema.index({ "stripe.paymentIntentId": 1 }, { sparse: true });
PaymentSchema.index({ "refunds.stripeRefundId": 1 }, { sparse: true });
PaymentSchema.index({ tenantId: 1, branchId: 1, createdAt: -1 });
PaymentSchema.index({ sessionId: 1 });
PaymentSchema.index({ status: 1, "stripe.expiresAt": 1 });

module.exports = mongoose.model("Payment", PaymentSchema);
module.exports.METHODS = METHODS;
module.exports.STATUSES = STATUSES;
module.exports.REFUND_REASONS = REFUND_REASONS;
module.exports.MAX_EVENTS = MAX_EVENTS;