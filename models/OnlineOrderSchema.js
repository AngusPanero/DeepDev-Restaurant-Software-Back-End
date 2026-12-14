const mongoose = require("mongoose");

// ─────────────────────────────────────────────────────────────────────────────
// Pedidos online (retiro en el local o envío a domicilio). Archivo propio: una
// instalación sin el módulo "pedidos_online" no lo carga.
//
// Ciclo de un pedido:
//   draft      → el cliente está pagando (todavía no autorizó la tarjeta)
//   pending    → Stripe AUTORIZÓ el importe (no lo cobró): espera al restaurante
//   accepting  → caja aceptó y se está cobrando (captura) · estado de paso
//   accepted   → cobrado; sale a cocina
//   ready      → listo para retirar / para salir
//   completed  → entregado
//   rejecting  → caja rechazó y se está liberando la tarjeta · estado de paso
//   rejected   → rechazado por el restaurante (no se cobró)
//   expired    → nadie respondió a tiempo, o venció la autorización (no se cobró)
//   cancelled  → el cliente no terminó de pagar
//   review     → Stripe autorizó un importe distinto: se liberó y queda para revisar
//
// Precios SIEMPRE calculados por el servidor (copiados acá como foto del momento).
// El estado se consulta con id + token (HMAC del servidor, no se guarda).
// ─────────────────────────────────────────────────────────────────────────────
const STATUSES = ["draft", "pending", "accepting", "accepted", "ready", "completed", "rejecting", "rejected", "expired", "cancelled", "review"];
const CHANNELS = ["retiro", "delivery"];
const REJECT_REASONS = ["sin_stock", "cerrado", "demora", "direccion", "otro"];
const LIMITS = { lines: 60, cartLines: 40, qty: 20, note: 200, name: 80, phone: 30, email: 254, street: 160, city: 80, postal: 16, events: 40, options: 30 };

const Who = new mongoose.Schema(
    { id: { type: mongoose.Schema.Types.ObjectId, ref: "Employee", default: null }, name: { type: String, maxlength: 80 } },
    { _id: false }
);
const OptionSnap = new mongoose.Schema(
    {
        groupKey:   { type: String, required: true, maxlength: 24 },
        optionKey:  { type: String, required: true, maxlength: 24 },
        name:       { type: String, maxlength: 80 },
        deltaCents: { type: Number, default: 0, validate: Number.isInteger },
    },
    { _id: false }
);
// Línea ya calculada (la misma forma que una comanda de mesa: así sale a cocina igual)
const LineSchema = new mongoose.Schema(
    {
        itemId:    { type: mongoose.Schema.Types.ObjectId, required: true },
        name:      { type: String, required: true, maxlength: 80 },
        qty:       { type: Number, required: true, min: 1, max: LIMITS.qty, validate: Number.isInteger },
        unitCents: { type: Number, required: true, min: 0, validate: Number.isInteger },
        options:   { type: [OptionSnap], default: [] },
        note:      { type: String, maxlength: LIMITS.note, default: "" },
        course:    { type: String, maxlength: 20 },
        station:   { type: String, maxlength: 20 },
        kind:      { type: String, enum: ["item", "set"], default: "item" },
        setRef: {
            type: new mongoose.Schema({
                instanceKey: { type: String, maxlength: 36 }, setId: { type: mongoose.Schema.Types.ObjectId }, setName: { type: String, maxlength: 80 },
                stepKey: { type: String, maxlength: 24 }, stepName: { type: String, maxlength: 80 },
            }, { _id: false }),
            default: null,
        },
    },
    { _id: false }
);
// Lo que eligió el cliente (sin precios): sirve para "repetir pedido" y "volver a pedir sin ese plato"
const CartLine = new mongoose.Schema(
    {
        itemId:  { type: mongoose.Schema.Types.ObjectId, required: true },
        qty:     { type: Number, required: true, min: 1, max: LIMITS.qty, validate: Number.isInteger },
        options: { type: [new mongoose.Schema({ groupKey: { type: String, maxlength: 24 }, optionKeys: [{ type: String, maxlength: 24 }] }, { _id: false })], default: [] },
        note:    { type: String, maxlength: LIMITS.note, default: "" },
        set:     { type: new mongoose.Schema({ setId: mongoose.Schema.Types.ObjectId, instanceKey: { type: String, maxlength: 36 }, stepKey: { type: String, maxlength: 24 } }, { _id: false }), default: null },
    },
    { _id: false }
);

const OnlineOrderSchema = new mongoose.Schema(
    {
        tenantId: { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, immutable: true },
        branchId: { type: mongoose.Schema.Types.ObjectId, ref: "Branch", required: true, immutable: true },
        code:     { type: String, required: true, maxlength: 8, immutable: true },  // lo que se dice en el mostrador
        channel:  { type: String, enum: CHANNELS, required: true, immutable: true },
        status:   { type: String, enum: STATUSES, required: true, default: "draft" },
        clientOpId: { type: String, required: true, maxlength: 64, immutable: true },

        customer: {
            name:       { type: String, required: true, maxlength: LIMITS.name },
            email:      { type: String, required: true, lowercase: true, maxlength: LIMITS.email },
            phone:      { type: String, required: true, maxlength: LIMITS.phone },
            uid:        { type: String, maxlength: 128, default: null },          // del token, nunca del body
            customerId: { type: mongoose.Schema.Types.ObjectId, ref: "Customer", default: null },
            clubMember: { type: Boolean, default: false },
        },
        delivery: {
            type: new mongoose.Schema({
                street: { type: String, maxlength: LIMITS.street, required: true }, floor: { type: String, maxlength: 40, default: "" },
                city: { type: String, maxlength: LIMITS.city, required: true }, postalCode: { type: String, maxlength: LIMITS.postal, default: "" },
                notes: { type: String, maxlength: LIMITS.note, default: "" },
                // Ubicación del móvil del cliente al pedir (solo envíos con zona). La da el
                // navegador del cliente: sirve para filtrar, la caja igual revisa la dirección.
                geo: {
                    type: new mongoose.Schema({
                        lat: { type: Number, min: -90, max: 90 }, lng: { type: Number, min: -180, max: 180 },
                        accuracyM: { type: Number, min: 0, max: 100_000 }, distanceKm: { type: Number, min: 0, max: 40_000 },
                        verified: { type: Boolean, default: false }, // false = sin ubicación (lo permitió el dueño): revisar a mano
                    }, { _id: false }),
                    default: null,
                },
            }, { _id: false }),
            default: null,
        },
        notes: { type: String, maxlength: LIMITS.note, default: "" },

        cart:  { type: [CartLine], validate: (v) => v.length >= 1 && v.length <= LIMITS.cartLines },
        lines: { type: [LineSchema], validate: (v) => v.length >= 1 && v.length <= LIMITS.lines },
        currency:         { type: String, enum: ["EUR", "CHF", "ARS"], required: true, immutable: true },
        subtotalCents:    { type: Number, required: true, min: 0, validate: Number.isInteger },
        deliveryFeeCents: { type: Number, default: 0, min: 0, validate: Number.isInteger },
        discountCents:    { type: Number, default: 0, min: 0, validate: Number.isInteger },
        totalCents:       { type: Number, required: true, min: 1, validate: Number.isInteger },
        // Descuento del club reservado al pagar; se canjea al aceptar y vuelve si no se acepta
        discount: {
            type: new mongoose.Schema({
                kind: { type: String, enum: ["coupon", "points"] }, couponId: { type: mongoose.Schema.Types.ObjectId, ref: "Coupon", default: null },
                points: { type: Number, default: 0, validate: Number.isInteger }, label: { type: String, maxlength: 120 },
                released: { type: Boolean, default: false },
            }, { _id: false }),
            default: null,
        },

        stripe: {
            paymentIntentId:   { type: String, maxlength: 80, default: null }, // se crea con el pedido (Payment Element)
            livemode:          { type: Boolean, default: null },
            authorizedAt:      { type: Date, default: null },
            capturedAt:        { type: Date, default: null },
            canceledAt:        { type: Date, default: null },
            lastError:         { type: String, maxlength: 120, default: null },
            syncedAt:          { type: Date, default: null },
        },

        timeoutMin: { type: Number, min: 1, max: 120, default: 10 },
        acceptBy:   { type: Date, default: null },   // si nadie responde antes, se rechaza solo
        lockedUntil: { type: Date, default: null },  // accepting / rejecting: quién lo tomó y hasta cuándo
        decision: {
            type: new mongoose.Schema({
                at: Date, by: Who, readyMinutes: { type: Number, min: 0, max: 240 }, readyAt: Date,
                reasonCode: { type: String, enum: [...REJECT_REASONS, "sin_respuesta", "pago"] }, reason: { type: String, maxlength: LIMITS.note },
                unavailable: [{ _id: false, itemId: mongoose.Schema.Types.ObjectId, name: { type: String, maxlength: 80 } }],
            }, { _id: false }),
            default: null,
        },
        readyAt:     { type: Date, default: null },
        completedAt: { type: Date, default: null },

        orderId:   { type: mongoose.Schema.Types.ObjectId, ref: "Order", default: null },
        paymentId: { type: mongoose.Schema.Types.ObjectId, ref: "Payment", default: null },
        saleId:    { type: mongoose.Schema.Types.ObjectId, ref: "Sale", default: null },

        mailed: {
            received: { type: Boolean, default: false }, accepted: { type: Boolean, default: false },
            rejected: { type: Boolean, default: false }, ready: { type: Boolean, default: false },
        },
        events: { type: [new mongoose.Schema({ type: { type: String, maxlength: 40 }, at: Date, note: { type: String, maxlength: 200 } }, { _id: false })], default: [] },
        // Borradores que nunca se pagaron: Mongo los borra solo (los pagados no llevan expireAt)
        expireAt: { type: Date, default: null },
    },
    { timestamps: true, versionKey: false }
);
OnlineOrderSchema.index({ tenantId: 1, clientOpId: 1 }, { unique: true, name: "un_pedido_por_operacion" });
OnlineOrderSchema.index({ "stripe.paymentIntentId": 1 }, { sparse: true });
OnlineOrderSchema.index({ tenantId: 1, branchId: 1, status: 1, createdAt: -1 });
OnlineOrderSchema.index({ status: 1, acceptBy: 1 });
OnlineOrderSchema.index({ "customer.uid": 1, createdAt: -1 }, { sparse: true });
OnlineOrderSchema.index({ expireAt: 1 }, { expireAfterSeconds: 0 });

// ─── Configuración de pedidos online (una por restaurante) ────────────────────
// Los horarios, la pausa y el tope cada 15 min ya están en cada local (Branch.ordering).
const OnlineSettingsSchema = new mongoose.Schema(
    {
        tenantId: { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, unique: true, immutable: true },
        setsEnabled: { type: Boolean, default: false }, // menús con precio cerrado también online
        branches: {
            type: [new mongoose.Schema({
                branchId:         { type: mongoose.Schema.Types.ObjectId, ref: "Branch", required: true },
                acceptTimeoutMin: { type: Number, min: 3, max: 60, default: 10, validate: Number.isInteger },
                deliveryFeeCents: { type: Number, min: 0, max: 10_000_000, default: 0, validate: Number.isInteger },
                minOrderCents:    { type: Number, min: 0, max: 100_000_000, default: 0, validate: Number.isInteger },
                defaultReadyMin:  { type: Number, min: 5, max: 180, default: 20, validate: Number.isInteger },
                // Zona de envío: radio en km desde el local (0 = sin límite)
                origin: {
                    type: new mongoose.Schema({ lat: { type: Number, min: -90, max: 90, required: true }, lng: { type: Number, min: -180, max: 180, required: true } }, { _id: false }),
                    default: null,
                },
                deliveryRadiusKm: { type: Number, min: 0, max: 50, default: 0 },
                allowUnverified:  { type: Boolean, default: false }, // sin ubicación del cliente: dejar pedir y que la caja revise
            }, { _id: false })],
            default: [],
            validate: (v) => v.length <= 40,
        },
        updatedAt: { type: Date, default: null },
    },
    { versionKey: false }
);

module.exports = {
    OnlineOrder: mongoose.model("OnlineOrder", OnlineOrderSchema),
    OnlineSettings: mongoose.model("OnlineSettings", OnlineSettingsSchema),
    STATUSES, CHANNELS, REJECT_REASONS, LIMITS,
};