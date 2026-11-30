const mongoose = require("mongoose");
const { LANGUAGES } = require("./MenuItemSchema");

// ─────────────────────────────────────────────────────────────────────────────
// Menús con precio cerrado (menú del día, degustación, ejecutivo): pasos con
// platos de la carta para elegir. Precio en la unidad mínima de la moneda.
// Puede tener días y horario (ej. lunes a viernes de 12:00 a 16:00).
// ─────────────────────────────────────────────────────────────────────────────
const LIMITS = { sets: 30, steps: 8, itemsPerStep: 40, name: 80, description: 300, maxPriceCents: 99_999_999 }; // alcanza también para ARS
const KEY = /^[a-z0-9-]{1,24}$/;
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/;

const i18n = (max, required) => new mongoose.Schema(
    Object.fromEntries(LANGUAGES.map((l) => [l, { type: String, trim: true, maxlength: max }])),
    {
        _id: false,
        validate: required
            ? { validator: (v) => LANGUAGES.some((l) => v?.[l]), message: "Falta el nombre en al menos un idioma" }
            : undefined,
    }
);

const StepSchema = new mongoose.Schema(
    {
        key:     { type: String, required: true, match: KEY },
        names:   { type: i18n(LIMITS.name, true), required: true }, // "Primer plato", "Postre"
        min:     { type: Number, default: 1, min: 0, max: LIMITS.itemsPerStep, validate: Number.isInteger },
        max:     { type: Number, default: 1, min: 1, max: LIMITS.itemsPerStep, validate: Number.isInteger },
        itemIds: {
            type: [{ type: mongoose.Schema.Types.ObjectId, ref: "MenuItem" }],
            validate: (v) => v.length >= 1 && v.length <= LIMITS.itemsPerStep,
        },
    },
    { _id: false }
);

const MenuSetSchema = new mongoose.Schema(
    {
        tenantId:     { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, index: true, immutable: true },
        names:        { type: i18n(LIMITS.name, true), required: true },
        descriptions: { type: i18n(LIMITS.description, false), default: () => ({}) },
        priceCents:   { type: Number, required: true, min: 0, max: LIMITS.maxPriceCents, validate: Number.isInteger },
        steps:        { type: [StepSchema], validate: (v) => v.length >= 1 && v.length <= LIMITS.steps },
        days:         { type: [{ type: Number, min: 0, max: 6 }], default: [0, 1, 2, 3, 4, 5, 6] },
        from:         { type: String, match: HHMM, default: null },
        to:           { type: String, match: HHMM, default: null },
        branchIds:    { type: [{ type: mongoose.Schema.Types.ObjectId, ref: "Branch" }], default: [] },
        active:       { type: Boolean, default: true },
        position:     { type: Number, default: 0, min: 0 },
        createdBy:    { type: String, required: true, immutable: true },
        updatedBy:    { type: String, default: null },
    },
    { timestamps: true, versionKey: false }
);

module.exports = mongoose.model("MenuSet", MenuSetSchema);
module.exports.LIMITS = LIMITS;