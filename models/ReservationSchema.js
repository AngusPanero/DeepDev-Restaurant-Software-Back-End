const mongoose = require("mongoose");
const { ALLERGENS, STATIONS } = require("./MenuItemSchema");

// ─────────────────────────────────────────────────────────────────────────────
// Reserva de mesa. La dan de alta Caja (el encargado) y el dueño. No bloquea
// la mesa: se puede abrir igual y el sistema avisa hasta qué hora hay que
// liberarla. La única regla dura: la misma mesa no puede tener dos reservas
// activas con menos de 30 min entre el fin de una y el inicio de la otra.
//
// Esa regla se chequea con el candado de reservas del plano tomado (atómico):
// dos encargados reservando la misma mesa a la vez → una 201 y una 409.
//
// Menú especial (opcional): precio cerrado por persona, armado con platos de la
// carta o creados solo para esta reserva (no ensucian la carta). Cada plato
// lleva estación (a qué pantalla / comandera va) y alérgenos (obligatorios en
// la UE aunque no esté en carta). "extraCents" = lo que cuesta pedir más.
//
// Datos personales mínimos (RGPD / nLPD): el teléfono solo lo ven Caja y el
// dueño; la reserva entera se borra sola (TTL) a los N días de terminar.
// ─────────────────────────────────────────────────────────────────────────────
const STATUSES = ["confirmada", "sentada", "no_vino", "cancelada"];
const ACTIVE = ["confirmada", "sentada"];
const GAP_MIN = 30; // separación mínima entre reservas de la misma mesa
const LIMITS = {
    tables: 6, guests: 50, name: 60, phone: 24, note: 200, title: 60,
    steps: 6, itemsPerStep: 15, items: 40, itemName: 60, itemNote: 120, qty: 50,
    minDuration: 30, maxDuration: 720, maxDaysAhead: 365, maxCents: 99_999_999,
};
const KEY = /^[a-z0-9-]{1,24}$/;

const WhoSchema = new mongoose.Schema(
    { id: { type: mongoose.Schema.Types.ObjectId, default: null }, name: { type: String, maxlength: 80 }, at: Date },
    { _id: false }
);

const SpecialItemSchema = new mongoose.Schema(
    {
        key:        { type: String, required: true, match: KEY },
        // De la carta (se copia nombre y datos al guardar) o creado para esta reserva (null)
        menuItemId: { type: mongoose.Schema.Types.ObjectId, ref: "MenuItem", default: null },
        name:       { type: String, required: true, trim: true, maxlength: LIMITS.itemName },
        station:    { type: String, enum: STATIONS, required: true },
        drink:      { type: Boolean, default: false }, // las bebidas salen al sentar, el resto espera "marchar"
        allergens:  { type: [{ type: String, enum: ALLERGENS }], default: [] },
        // true = una por comensal; false = cantidad fija para la mesa (tablas para compartir)
        perPerson:  { type: Boolean, default: true },
        qty:        { type: Number, min: 1, max: LIMITS.qty, default: 1, validate: Number.isInteger },
        extraCents: { type: Number, required: true, min: 0, max: LIMITS.maxCents, validate: Number.isInteger },
        note:       { type: String, trim: true, maxlength: LIMITS.itemNote, default: "" },
    },
    { _id: false }
);
const SpecialStepSchema = new mongoose.Schema(
    {
        key:   { type: String, required: true, match: KEY },
        name:  { type: String, required: true, trim: true, maxlength: 40 },
        items: { type: [SpecialItemSchema], validate: (v) => v.length >= 1 && v.length <= LIMITS.itemsPerStep },
    },
    { _id: false }
);
const SpecialSchema = new mongoose.Schema(
    {
        title:               { type: String, required: true, trim: true, maxlength: LIMITS.title },
        pricePerPersonCents: { type: Number, required: true, min: 0, max: LIMITS.maxCents, validate: Number.isInteger },
        steps:               { type: [SpecialStepSchema], validate: (v) => v.length >= 1 && v.length <= LIMITS.steps },
    },
    { _id: false }
);

const ReservationSchema = new mongoose.Schema(
    {
        tenantId:    { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, immutable: true },
        branchId:    { type: mongoose.Schema.Types.ObjectId, ref: "Branch", required: true, immutable: true },
        tableKeys:   { type: [{ type: String, match: KEY }], validate: (v) => v.length >= 1 && v.length <= LIMITS.tables },
        tableLabels: { type: [{ type: String, maxlength: 12 }], default: [] },
        startAt:     { type: Date, required: true },
        endAt:       { type: Date, required: true },
        durationMin: { type: Number, required: true, min: LIMITS.minDuration, max: LIMITS.maxDuration, validate: Number.isInteger },
        guests:      { type: Number, required: true, min: 1, max: LIMITS.guests, validate: Number.isInteger },
        name:        { type: String, required: true, trim: true, maxlength: LIMITS.name },
        phone:       { type: String, trim: true, maxlength: LIMITS.phone, default: "" },
        note:        { type: String, trim: true, maxlength: LIMITS.note, default: "" },
        status:      { type: String, enum: STATUSES, default: "confirmada" },
        special:     { type: SpecialSchema, default: null },

        sessionId:   { type: mongoose.Schema.Types.ObjectId, ref: "TableSession", default: null },
        seatedAt:    { type: Date, default: null },
        createdBy:   { type: WhoSchema, required: true },
        updatedBy:   { type: WhoSchema, default: null },
        closedBy:    { type: WhoSchema, default: null }, // quién canceló o marcó "no vino"
        expireAt:    { type: Date, required: true },     // TTL: fin + días que el local guarda reservas
    },
    { timestamps: true, versionKey: false }
);
ReservationSchema.index({ branchId: 1, status: 1, startAt: 1 });
ReservationSchema.index({ branchId: 1, tableKeys: 1, status: 1, endAt: 1 });
ReservationSchema.index({ expireAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model("Reservation", ReservationSchema);
module.exports.STATUSES = STATUSES;
module.exports.ACTIVE = ACTIVE;
module.exports.GAP_MIN = GAP_MIN;
module.exports.LIMITS = LIMITS;