const mongoose = require("mongoose");

// ─────────────────────────────────────────────────────────────────────────────
// Comanda: lo que un camarero envía de una vez a una mesa. Lo que está en la
// vista previa del equipo NO existe acá: solo se guarda al enviar.
// Nombres y precios se copian (foto del momento): si mañana cambia la carta,
// la comanda de hoy no cambia. clientOpId único = la misma comanda reenviada
// por un corte de wifi se guarda una sola vez.
// Mientras la mesa está abierta no vence; al cerrarla se le pone expireAt
// (30 días) y Mongo la borra sola (TTL).
// ─────────────────────────────────────────────────────────────────────────────
const LIMITS = { lines: 150, qty: 50, note: 200, options: 30, setsPerOrder: 20, reprints: 20 };

const OptionSnapSchema = new mongoose.Schema(
    {
        groupKey:   { type: String, required: true, maxlength: 24 },
        optionKey:  { type: String, required: true, maxlength: 24 },
        name:       { type: String, maxlength: 80 },
        deltaCents: { type: Number, default: 0, validate: Number.isInteger },
    },
    { _id: false }
);

const VOID_REASONS = {
    cliente: "Solicitud del cliente",
    error_comanda: "Error al tomar la comanda",
    demora: "Demora de cocina",
    devuelto: "Plato devuelto",
    agotado: "Producto agotado",
    invitacion: "Invitación de la casa",
    otro: "Otro",
};
const VoidSchema = new mongoose.Schema(
    {
        qty:        { type: Number, min: 1, validate: Number.isInteger },
        reasonCode: { type: String, enum: Object.keys(VOID_REASONS) },
        reason:     { type: String, maxlength: 160 },
        at:         Date,
        by:         { id: mongoose.Schema.Types.ObjectId, name: String },
        // Sin internet: hecha en el equipo sin clave verificada por el servidor (queda para revisar)
        offline:    { type: Boolean, default: false },
        clientOpId: { type: String, maxlength: 40, default: null }, // una anulación reenviada no se aplica dos veces
    },
    { _id: false }
);

// sin_stock = cocina avisa que no hay (le llega al camarero para anularlo o cambiarlo)
const KITCHEN_STATUS = ["nuevo", "preparando", "listo", "sin_stock"];
const PRICE_REASONS = {
    descuento: "Descuento",
    invitacion: "Invitación de la casa",
    agregado: "Agregado que no está en la carta",
    sin: "Se quitó algo del plato",
    error_precio: "Precio mal cargado",
    otro: "Otro",
};
const WhoSnap = { id: mongoose.Schema.Types.ObjectId, name: String };
const PriceChangeSchema = new mongoose.Schema(
    {
        fromCents:  { type: Number, min: 0, validate: Number.isInteger },
        toCents:    { type: Number, min: 0, validate: Number.isInteger },
        reasonCode: { type: String, enum: Object.keys(PRICE_REASONS) },
        reason:     { type: String, maxlength: 160 },
        at:         Date,
        by:         WhoSnap,
    },
    { _id: false }
);
const MoveSchema = new mongoose.Schema(
    { qty: { type: Number, min: 1, validate: Number.isInteger }, toTableKey: String, toTableLabel: String, at: Date, by: WhoSnap },
    { _id: false }
);

const LineSchema = new mongoose.Schema(
    {
        itemId:    { type: mongoose.Schema.Types.ObjectId, ref: "MenuItem", required: true },
        name:      { type: String, required: true, maxlength: 80 },
        // Puede bajar a 0 si TODAS sus unidades se movieron a otra mesa (queda el registro en moves)
        qty:       { type: Number, required: true, min: 0, max: LIMITS.qty, validate: Number.isInteger },
        unitCents: { type: Number, required: true, min: 0, validate: Number.isInteger }, // precio + extras
        options:   { type: [OptionSnapSchema], default: [] },
        note:      { type: String, maxlength: LIMITS.note, default: "" },
        course:    { type: String, maxlength: 20 },
        station:   { type: String, maxlength: 20 },

        // "item" = plato suelto o plato dentro de un menú; "set" = la línea del
        // menú con su precio cerrado (sus platos van con precio 0 + suplementos)
        kind:   { type: String, enum: ["item", "set"], default: "item" },
        setRef: {
            type: new mongoose.Schema(
                {
                    instanceKey: { type: String, required: true, maxlength: 36 }, // un menú pedido (agrupa sus líneas)
                    setId:    { type: mongoose.Schema.Types.ObjectId, ref: "MenuSet", required: true },
                    setName:  { type: String, maxlength: 80 },
                    stepKey:  { type: String, maxlength: 24 },
                    stepName: { type: String, maxlength: 80 },
                },
                { _id: false }
            ),
            default: null,
        },
        // En espera: se envió pero cocina no lo prepara hasta que el camarero lo "marcha"
        held:    { type: Boolean, default: false },
        firedAt: { type: Date, default: null },
        // Ya salió a la mesa (lo marca el camarero; se puede deshacer)
        served:  {
            type: new mongoose.Schema({ at: Date, by: { id: mongoose.Schema.Types.ObjectId, name: String } }, { _id: false }),
            default: null,
        },
        // Anulaciones: se puede anular por unidades (3 croquetas → anular 1).
        // voidedQty = unidades anuladas; voided se completa cuando se anula todo.
        voidedQty: { type: Number, default: 0, min: 0, validate: Number.isInteger },
        voids:     { type: [VoidSchema], default: [] },
        voided:    { type: VoidSchema, default: null },
        // Cambios de precio puntuales desde caja (descuento, agregado no cargado…)
        priceChanges: { type: [PriceChangeSchema], default: [] },
        // Unidades que se pasaron a otra mesa (error de carga)
        moves:     { type: [MoveSchema], default: [] },
        // Si la línea llegó desde otra mesa
        movedFrom: { type: new mongoose.Schema({ tableKey: String, tableLabel: String }, { _id: false }), default: null },
        // Línea del menú especial de una reserva: el cubierto (kind "set"), sus platos
        // (precio 0) o un extra pedido después. Solo Caja o el dueño la pueden quitar.
        resRef: {
            type: new mongoose.Schema(
                {
                    reservationId: { type: mongoose.Schema.Types.ObjectId, ref: "Reservation", required: true },
                    itemKey:       { type: String, maxlength: 24, default: null },
                    extra:         { type: Boolean, default: false },
                },
                { _id: false }
            ),
            default: null,
        },
        // Estado en cocina / barra (pantalla de comandas): nuevo → preparando → listo (o sin_stock: no hay)
        kitchen: {
            type: new mongoose.Schema({ status: { type: String, enum: KITCHEN_STATUS }, at: Date, by: WhoSnap }, { _id: false }),
            default: null,
        },
    },
    { _id: true }
);

const OrderSchema = new mongoose.Schema(
    {
        tenantId:   { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, immutable: true },
        branchId:   { type: mongoose.Schema.Types.ObjectId, ref: "Branch", required: true, immutable: true },
        sessionId:  { type: mongoose.Schema.Types.ObjectId, ref: "TableSession", required: true, index: true, immutable: true },
        tableKey:   { type: String, required: true, maxlength: 24 },
        clientOpId: { type: String, required: true, maxlength: 64, immutable: true },
        lines:      { type: [LineSchema], validate: (v) => v.length >= 1 && v.length <= LIMITS.lines },
        totalCents: { type: Number, required: true, min: 0, validate: Number.isInteger },
        sentBy:     { id: { type: mongoose.Schema.Types.ObjectId, ref: "Employee" }, name: String },
        deviceId:   { type: mongoose.Schema.Types.ObjectId, ref: "Device" },
        // Comanda creada al mover líneas desde otra mesa
        movedFrom:  { type: new mongoose.Schema({ tableKey: String, tableLabel: String, orderId: mongoose.Schema.Types.ObjectId }, { _id: false }), default: null },
        expireAt:   { type: Date, default: null },
        // Reimpresiones (se perdió el papel de la comanda): quién, cuándo y de qué estación.
        // Append-only y con tope: sirven de registro y evitan llenar la cocina de papel.
        reprints: {
            type: [new mongoose.Schema({
                stations:   { type: [{ type: String, enum: ["cocina", "barra"] }], required: true },
                at:         { type: Date, required: true },
                by:         WhoSnap,
                deviceId:   { type: mongoose.Schema.Types.ObjectId, ref: "Device" },
                clientOpId: { type: String, required: true, maxlength: 64 },
            }, { _id: false })],
            default: [],
        },
        lastReprintAt: { type: Date, default: null },
        // A qué comandera fue cada estación al enviar (lo decide el servidor: utils/printRouting.js).
        // how: auto | regla | manual (lo cambió el camarero) | defecto | sin_impresora
        printTargets: {
            type: [new mongoose.Schema({
                station:     { type: String, enum: ["cocina", "barra"], required: true },
                printerId:   { type: mongoose.Schema.Types.ObjectId, ref: "Printer", default: null },
                printerName: { type: String, maxlength: 60, default: null },
                how:         { type: String, enum: ["auto", "regla", "manual", "defecto", "sin_impresora"], required: true },
            }, { _id: false })],
            default: [],
        },
        // Se avisó que parecía repetida (mismo producto a la misma mesa hace poco) y quien envió confirmó igual
        duplicateConfirmed: { type: Boolean, default: false },
        // Cargada sin internet: cuándo pasó en el local (la comanda llegó al servidor después)
        offlineAt: { type: Date, default: null },
    },
    { timestamps: true, versionKey: false }
);
OrderSchema.index({ tenantId: 1, clientOpId: 1 }, { unique: true, name: "comanda_una_sola_vez" });
OrderSchema.index({ expireAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model("Order", OrderSchema);
module.exports.LIMITS = LIMITS;
module.exports.VOID_REASONS = VOID_REASONS;
module.exports.PRICE_REASONS = PRICE_REASONS;
module.exports.KITCHEN_STATUS = KITCHEN_STATUS;