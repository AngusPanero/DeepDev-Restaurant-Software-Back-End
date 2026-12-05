const mongoose = require("mongoose");

// Local de un restaurante. Todo lo que pasa en sala, cocina y pedidos cuelga
// de un branchId, y SIEMPRE se busca junto con su tenantId: { _id, tenantId }.
// La moneda NO se guarda por local: es la de la instalación (variable CURRENCY).
const LANGUAGES = ["es", "en", "de", "it", "fr"];
const CHANNELS = ["pickup", "delivery"];
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/;
const YMD = /^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/;

// Zona horaria IANA válida (Europe/Madrid, Atlantic/Canary, Europe/Zurich...).
// Se valida con Intl: un valor inventado haría fallar todos los horarios.
const isValidTimeZone = (tz) => {
    if (typeof tz !== "string" || tz.length > 64) return false;
    try {
        new Intl.DateTimeFormat("en-US", { timeZone: tz });
        return true;
    } catch {
        return false;
    }
};

const maxItems = (n) => ({ validator: (v) => !Array.isArray(v) || v.length <= n, message: `Máximo ${n} elementos` });

// Punto GeoJSON completo: tipo y [lng, lat] obligatorios
const PointSchema = new mongoose.Schema(
    {
        type:        { type: String, enum: ["Point"], required: true },
        coordinates: {
            type: [Number],
            required: true,
            validate: {
                validator: (v) => v.length === 2 && v[0] >= -180 && v[0] <= 180 && v[1] >= -90 && v[1] <= 90,
                message: "Coordenadas inválidas",
            },
        },
    },
    { _id: false }
);

// Franja de pedidos online: día de la semana (0 = domingo) y horario local
const OrderingSlotSchema = new mongoose.Schema(
    {
        channel: { type: String, enum: CHANNELS, required: true },
        day:     { type: Number, min: 0, max: 6, required: true },
        open:    { type: String, match: HHMM, required: true },
        close:   { type: String, match: HHMM, required: true },
    },
    { _id: false }
);

// Día especial: feriado, cierre puntual u horario distinto
const SpecialDaySchema = new mongoose.Schema(
    {
        date:   { type: String, match: YMD, required: true }, // fecha local del restaurante
        closed: { type: Boolean, default: true },
        open:   { type: String, match: HHMM, default: null },
        close:  { type: String, match: HHMM, default: null },
        note:   { type: String, trim: true, maxlength: 120, default: null },
    },
    { _id: false }
);

const BranchSchema = new mongoose.Schema(
    {
        tenantId: { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, index: true, immutable: true },
        name:     { type: String, required: true, trim: true, minlength: 2, maxlength: 120 },

        address: {
            street:     { type: String, trim: true, maxlength: 160, required: true },
            city:       { type: String, trim: true, maxlength: 80, required: true },
            postalCode: { type: String, trim: true, maxlength: 16, default: null },
            country:    { type: String, enum: ["ES", "CH", "AR"], required: true },
        },
        // Coordenadas del local (GeoJSON): de acá salen la zona horaria y las zonas de reparto.
        // Sin valor por defecto: si no hay coordenadas el campo no existe (un punto
        // incompleto haría que el índice geográfico rechace el guardado).
        location: { type: PointSchema, default: undefined },

        // Se completan desde la dirección (no desde el navegador de quien lo carga)
        timezone:        { type: String, required: true, validate: { validator: isValidTimeZone, message: "Zona horaria inválida" } },
        languages:       { type: [{ type: String, enum: LANGUAGES }], default: ["es"], validate: maxItems(LANGUAGES.length) },
        defaultLanguage: { type: String, enum: LANGUAGES, default: "es" },

        // "Cerrado físicamente": solo entran admin, encargado y superadmin
        physicallyClosed: { type: Boolean, default: false },

        // ── Pedidos online (sección 7.11 de la especificación) ──────────────
        ordering: {
            enabled:            { type: Boolean, default: false },
            slots:              { type: [OrderingSlotSchema], default: [], validate: maxItems(42) },
            specialDays:        { type: [SpecialDaySchema], default: [], validate: maxItems(120) },
            lastOrderMinutes:   { type: Number, min: 0, max: 180, default: 30 },
            pausedUntil:        { type: Date, default: null },
            pauseReason:        { type: String, trim: true, maxlength: 160, default: null },
            maxOrdersPer15Min:  { type: Number, min: 1, max: 500, default: null }, // null = sin tope
        },

        // ── Reservas de mesa ─────────────────────────────────────────────────
        reservations: {
            durationMin:        { type: Number, min: 30, max: 720, default: 90 },  // duración estimada por defecto
            specialDurationMin: { type: Number, min: 30, max: 720, default: 180 }, // con menú especial
            noShowAlertMin:     { type: Number, min: 5, max: 120, default: 20 },   // marca "no llegó" pasados X min
            keepDays:           { type: Number, min: 1, max: 365, default: 30 },   // días que se guarda (datos personales)
        },

        // ── Pedidos repetidos ────────────────────────────────────────────────
        // Mismo producto (con las mismas opciones) a la misma mesa dentro del plazo:
        // se avisa antes de enviar. windowMin 0 = apagado. Las categorías de la lista no avisan
        // (las bebidas se repiten a propósito: "otra ronda").
        duplicateCheck: {
            windowMin:       { type: Number, min: 0, max: 30, default: 5, validate: Number.isInteger },
            skipCategoryIds: { type: [{ type: mongoose.Schema.Types.ObjectId, ref: "MenuCategory" }], default: [], validate: maxItems(50) },
        },

        // ── Destinos de impresión ────────────────────────────────────────────
        // Reglas fijas del dueño (planta + estación → impresora) y la impresora por defecto.
        // Lo demás se resuelve solo con la estación y las plantas de cada impresora.
        printRouting: {
            defaultPrinterId: { type: mongoose.Schema.Types.ObjectId, ref: "Printer", default: null },
            routes: {
                type: [new mongoose.Schema({
                    floorKey:  { type: String, required: true, match: /^[a-z0-9-]{1,24}$/ },
                    station:   { type: String, enum: ["cocina", "barra"], required: true },
                    printerId: { type: mongoose.Schema.Types.ObjectId, ref: "Printer", required: true },
                }, { _id: false })],
                default: [],
                validate: maxItems(20),
            },
        },

        status: { type: String, enum: ["active", "inactive"], default: "active", index: true },
    },
    { timestamps: true, versionKey: false }
);

BranchSchema.index({ tenantId: 1, name: 1 }, { unique: true });
BranchSchema.index({ location: "2dsphere" }); // los documentos sin location se saltean

module.exports = mongoose.model("Branch", BranchSchema);
module.exports.LANGUAGES = LANGUAGES;
module.exports.isValidTimeZone = isValidTimeZone;