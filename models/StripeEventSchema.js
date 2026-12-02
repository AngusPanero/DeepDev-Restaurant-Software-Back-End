const mongoose = require("mongoose");

// ─────────────────────────────────────────────────────────────────────────────
// Eventos de Stripe ya recibidos (webhook). Stripe puede mandar el mismo
// evento más de una vez y en cualquier orden: el id único hace que cada uno se
// procese UNA sola vez. Si el proceso falla, queda "failed" y el reintento de
// Stripe lo vuelve a tomar. Se guarda 90 días (TTL) para auditoría.
// No se guarda el evento entero (puede traer datos del cliente): solo lo justo.
// ─────────────────────────────────────────────────────────────────────────────
const StripeEventSchema = new mongoose.Schema(
    {
        eventId:   { type: String, required: true, maxlength: 80 },
        type:      { type: String, required: true, maxlength: 80 },
        livemode:  { type: Boolean, default: false },
        objectId:  { type: String, maxlength: 80, default: null }, // checkout session / refund / charge
        paymentId: { type: mongoose.Schema.Types.ObjectId, ref: "Payment", default: null },
        status:    { type: String, enum: ["processing", "done", "ignored", "failed"], default: "processing" },
        note:      { type: String, maxlength: 240, default: null },
        attempts:  { type: Number, default: 1 },
        lockedUntil: { type: Date, default: null },
        expireAt:  { type: Date, required: true },
    },
    { timestamps: true, versionKey: false }
);
StripeEventSchema.index({ eventId: 1 }, { unique: true });
StripeEventSchema.index({ expireAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model("StripeEvent", StripeEventSchema);