const mongoose = require("mongoose");

// ─────────────────────────────────────────────────────────────────────────────
// Registro de movimientos del club (solo se agrega, nunca se edita ni borra):
// cada sello, punto, cupón y vinculación de un cliente a una mesa, con quién
// y desde qué mesa o venta. Sirve para auditar abusos (un empleado que vincula
// siempre la misma cuenta) y para responder "¿por qué tengo estos puntos?".
// key única (opcional) = idempotencia: el mismo hecho no se registra dos veces.
// ─────────────────────────────────────────────────────────────────────────────
const KINDS = [
    "link",            // cliente vinculado a una mesa (QR o código)
    "stamp",           // sello sumado al cerrar la mesa
    "stamp_revert",    // devolución que dejó la venta por debajo del mínimo
    "stamp_reward",    // llegó a la meta: se emitió el premio y se reinició
    "stamp_expire",
    "points_earn",     // puntos ganados al cerrar la mesa
    "points_adjust",   // recálculo por una devolución posterior
    "points_redeem",   // puntos usados como descuento (al aplicarlo en la mesa)
    "points_release",  // descuento con puntos quitado: vuelven
    "points_expire",
    "coupon_issued", "coupon_applied", "coupon_released", "coupon_redeemed", "coupon_revoked", "coupon_expired",
    "joined", "left",
];

const LoyaltyLedgerSchema = new mongoose.Schema(
    {
        tenantId:   { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, immutable: true },
        customerId: { type: mongoose.Schema.Types.ObjectId, ref: "Customer", required: true, immutable: true },
        kind:       { type: String, enum: KINDS, required: true, immutable: true },
        delta:      { type: Number, default: 0, validate: Number.isInteger, immutable: true },
        branchId:   { type: mongoose.Schema.Types.ObjectId, ref: "Branch", default: null, immutable: true },
        sessionId:  { type: mongoose.Schema.Types.ObjectId, ref: "TableSession", default: null, immutable: true },
        saleId:     { type: mongoose.Schema.Types.ObjectId, ref: "Sale", default: null, immutable: true },
        couponId:   { type: mongoose.Schema.Types.ObjectId, ref: "Coupon", default: null, immutable: true },
        by: {
            type: new mongoose.Schema({ id: { type: mongoose.Schema.Types.ObjectId, ref: "Employee" }, name: { type: String, maxlength: 80 } }, { _id: false }),
            default: null,
        },
        note: { type: String, maxlength: 200, default: "", immutable: true },
        key:  { type: String, maxlength: 120, default: undefined, immutable: true },
        at:   { type: Date, default: Date.now, immutable: true },
    },
    { versionKey: false }
);

LoyaltyLedgerSchema.index({ customerId: 1, at: -1 });
LoyaltyLedgerSchema.index({ tenantId: 1, kind: 1, at: -1 });
LoyaltyLedgerSchema.index({ key: 1 }, { unique: true, sparse: true, name: "movimiento_una_sola_vez" });

module.exports = mongoose.model("LoyaltyLedger", LoyaltyLedgerSchema);
module.exports.KINDS = KINDS;