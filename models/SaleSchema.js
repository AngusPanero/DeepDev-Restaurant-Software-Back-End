const mongoose = require("mongoose");

// ─────────────────────────────────────────────────────────────────────────────
// Venta cerrada: el registro PERMANENTE para métricas y balances. Se crea al
// cerrar una mesa con lo cobrado (cuánto, cuándo, cómo y quién) y un resumen
// por plato. Sin TTL: las comandas se borran al mes, esto queda.
// Es chico a propósito (un documento por mesa cerrada).
// ─────────────────────────────────────────────────────────────────────────────
const SaleSchema = new mongoose.Schema(
    {
        tenantId:   { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, immutable: true },
        branchId:   { type: mongoose.Schema.Types.ObjectId, ref: "Branch", required: true, immutable: true },
        sessionId:  { type: mongoose.Schema.Types.ObjectId, ref: "TableSession", required: true, immutable: true },
        channel:    { type: String, enum: ["sala", "retiro", "delivery"], default: "sala" },
        tableLabel: { type: String, maxlength: 12 },
        guests:     { type: Number, min: 0, max: 50 },
        currency:   { type: String, enum: ["EUR", "CHF", "ARS"], required: true },
        openedAt:   { type: Date, required: true },
        closedAt:   { type: Date, required: true },

        totalCents:  { type: Number, required: true, min: 0, validate: Number.isInteger },
        paidCents:   { type: Number, required: true, min: 0, validate: Number.isInteger },
        tipCents:    { type: Number, default: 0, min: 0, validate: Number.isInteger },
        voidedCents: { type: Number, default: 0, min: 0, validate: Number.isInteger },
        payments: [{
            _id: false,
            method:      { type: String, enum: ["cash", "card", "qr", "other"], required: true },
            amountCents: { type: Number, required: true, validate: Number.isInteger },
            tipCents:    { type: Number, default: 0, validate: Number.isInteger },
            at:          { type: Date, required: true },
            byId:        { type: mongoose.Schema.Types.ObjectId, ref: "Employee" },
            paymentId:   { type: mongoose.Schema.Types.ObjectId, ref: "Payment" },
        }],
        // Devoluciones hechas después de cerrar la mesa (las de antes ya bajaron paidCents)
        refundedCents:    { type: Number, default: 0, min: 0, validate: Number.isInteger },
        refundedTipCents: { type: Number, default: 0, min: 0, validate: Number.isInteger },
        refunds: [{
            _id: false,
            paymentId:   { type: mongoose.Schema.Types.ObjectId, ref: "Payment" },
            refundId:    { type: mongoose.Schema.Types.ObjectId },
            method:      { type: String, enum: ["cash", "card", "qr", "other"] },
            amountCents: { type: Number, validate: Number.isInteger },
            tipPartCents: { type: Number, default: 0, validate: Number.isInteger },
            reason:      { type: String, maxlength: 20 },
            at:          { type: Date },
        }],
        items: [{
            _id: false,
            kind:       { type: String, enum: ["item", "set"], default: "item" }, // set = menú con precio cerrado (itemId es el del menú)
            itemId:     { type: mongoose.Schema.Types.ObjectId },
            name:       { type: String, maxlength: 80 },
            qty:        { type: Number, validate: Number.isInteger },
            totalCents: { type: Number, validate: Number.isInteger },
        }],
        // Descuento del club (totalCents ya lo trae restado: bruto = totalCents + discountCents)
        discountCents: { type: Number, default: 0, min: 0, validate: Number.isInteger },
        discount: {
            type: new mongoose.Schema({
                kind: { type: String, enum: ["coupon", "points"] },
                couponId: { type: mongoose.Schema.Types.ObjectId, ref: "Coupon" },
                points: { type: Number, validate: Number.isInteger },
                label: { type: String, maxlength: 120 },
            }, { _id: false }),
            default: null,
        },
        // Lo que dio la venta en el club (para recalcular si hay devoluciones después)
        club: {
            type: new mongoose.Schema({
                customerId:    { type: mongoose.Schema.Types.ObjectId, ref: "Customer" },
                processed:     { type: Boolean, default: false },
                stampCounted:  { type: Boolean, default: false },
                pointsEarned:  { type: Number, default: 0, validate: Number.isInteger },
                earnPerUnitCenti: { type: Number, default: 0, validate: Number.isInteger },
                minSpendCents: { type: Number, default: 0, validate: Number.isInteger },
            }, { _id: false }),
            default: null,
        },
        staffIds: [{ type: mongoose.Schema.Types.ObjectId, ref: "Employee" }],
        closedBy: { type: mongoose.Schema.Types.ObjectId, ref: "Employee" },
    },
    { timestamps: true, versionKey: false }
);
SaleSchema.index({ tenantId: 1, branchId: 1, closedAt: -1 });
SaleSchema.index({ sessionId: 1 }, { unique: true, name: "una_venta_por_cuenta" });

module.exports = mongoose.model("Sale", SaleSchema);