const mongoose = require("mongoose");

// ─────────────────────────────────────────────────────────────────────────────
// Cupón de un cliente del club. Lo emite SOLO el servidor (bienvenida,
// cumpleaños, "te extrañamos", premio de sellos): no hay ruta para crearlo a
// mano. Es de un solo uso y NO acumulable: una cuenta lleva como mucho un
// descuento (cupón o puntos), lo controla la cuenta de la mesa.
//
// Estados (cada paso es atómico, con el estado anterior en la condición):
//   active → reserved (aplicado a una mesa abierta) → redeemed (mesa cerrada)
//   reserved → active (se quitó o la mesa se canceló)
//   active → expired (venció) · active/reserved → revoked (devolución, baja)
// issueKey único = el mismo cupón no se emite dos veces aunque el proceso
// programado corra dos veces o dos instancias a la vez.
// ─────────────────────────────────────────────────────────────────────────────
const SOURCES = ["welcome", "birthday", "winback", "stamps"];
const TYPES = ["percent", "fixed", "item"];
const STATUS = ["active", "reserved", "redeemed", "expired", "revoked"];
const CHANNELS = ["sala", "online", "ambos"];

const WhoSchema = new mongoose.Schema(
    { id: { type: mongoose.Schema.Types.ObjectId, ref: "Employee" }, name: { type: String, maxlength: 80 } },
    { _id: false }
);

const CouponSchema = new mongoose.Schema(
    {
        tenantId:   { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, immutable: true },
        customerId: { type: mongoose.Schema.Types.ObjectId, ref: "Customer", required: true, immutable: true },
        source:     { type: String, enum: SOURCES, required: true, immutable: true },
        issueKey:   { type: String, required: true, maxlength: 80, immutable: true },
        code:       { type: String, required: true, maxlength: 12, immutable: true }, // solo para mostrar (no sirve para canjear)

        // Lo que vale (foto del momento de emitirlo: si el dueño cambia la configuración, este no cambia)
        type:          { type: String, enum: TYPES, required: true, immutable: true },
        percent:       { type: Number, min: 1, max: 100, default: null },
        capCents:      { type: Number, min: 1, default: null },
        fixedCents:    { type: Number, min: 1, default: null },
        menuItemId:    { type: mongoose.Schema.Types.ObjectId, ref: "MenuItem", default: null },
        itemName:      { type: String, maxlength: 80, default: "" },
        minSpendCents: { type: Number, min: 0, default: 0, validate: Number.isInteger },
        channel:       { type: String, enum: CHANNELS, default: "ambos" },

        status:    { type: String, enum: STATUS, default: "active" },
        validFrom: { type: Date, required: true },
        expiresAt: { type: Date, default: null }, // null = no vence

        reserved: {
            type: new mongoose.Schema({
                sessionId: { type: mongoose.Schema.Types.ObjectId, ref: "TableSession" },
                branchId:  { type: mongoose.Schema.Types.ObjectId, ref: "Branch" },
                at: Date, by: WhoSchema,
            }, { _id: false }),
            default: null,
        },
        redeemed: {
            type: new mongoose.Schema({
                sessionId: { type: mongoose.Schema.Types.ObjectId, ref: "TableSession" },
                saleId:    { type: mongoose.Schema.Types.ObjectId, ref: "Sale" },
                branchId:  { type: mongoose.Schema.Types.ObjectId, ref: "Branch" },
                discountCents: { type: Number, validate: Number.isInteger },
                at: Date, by: WhoSchema,
            }, { _id: false }),
            default: null,
        },
        revokedReason: { type: String, maxlength: 120, default: null },
        mailedAt: { type: Date, default: null },
    },
    { timestamps: true, versionKey: false }
);

CouponSchema.index({ tenantId: 1, issueKey: 1 }, { unique: true, name: "cupon_una_sola_vez" });
CouponSchema.index({ customerId: 1, status: 1 });
CouponSchema.index({ status: 1, expiresAt: 1 });
CouponSchema.index({ "reserved.sessionId": 1 }, { sparse: true });

module.exports = mongoose.model("Coupon", CouponSchema);
module.exports.SOURCES = SOURCES;
module.exports.TYPES = TYPES;
module.exports.STATUS = STATUS;
module.exports.CHANNELS = CHANNELS;