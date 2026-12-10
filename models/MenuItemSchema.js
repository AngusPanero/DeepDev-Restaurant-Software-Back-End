const mongoose = require("mongoose");

// ─────────────────────────────────────────────────────────────────────────────
// Carta del restaurante: categorías y platos. Una sola carta por restaurante;
// cada plato puede limitarse a algunos locales (branchIds vacío = todos).
//
// Precios SIEMPRE en la unidad mínima de la moneda de la instalación (céntimos,
// rappen o centavos) y como entero: nada de decimales que se redondean mal.
// El front muestra y manda el número, pero el total de cada pedido lo vuelve a
// calcular el back desde acá.
// ─────────────────────────────────────────────────────────────────────────────
const LANGUAGES = ["es", "en", "de", "it", "fr"];
// Los 14 alérgenos de declaración obligatoria en la UE (Reglamento 1169/2011)
const ALLERGENS = [
    "gluten", "crustaceos", "huevo", "pescado", "cacahuetes", "soja", "lacteos",
    "frutos_cascara", "apio", "mostaza", "sesamo", "sulfitos", "altramuces", "moluscos",
];
const COURSES = ["bebida", "entrante", "principal", "postre", "otro"];
const STATIONS = ["cocina", "barra"];
const LIMITS = {
    categories: 60, items: 500, groups: 8, options: 20, name: 80, description: 300,
    maxPriceCents: 99_999_999, maxDeltaCents: 50_000_000, // alcanza también para ARS
    images: 5, // fotos por plato
};
const IMAGE_KEY = /^[a-f0-9]{24}$/;
const KEY = /^[a-z0-9-]{1,24}$/;

// Texto en varios idiomas: { es: "Croquetas", en: "Croquettes", ... }
const i18n = (max, required) => new mongoose.Schema(
    Object.fromEntries(LANGUAGES.map((l) => [l, { type: String, trim: true, maxlength: max }])),
    {
        _id: false,
        validate: required
            ? { validator: (v) => LANGUAGES.some((l) => v?.[l]), message: "Falta el nombre en al menos un idioma" }
            : undefined,
    }
);

const OptionSchema = new mongoose.Schema(
    {
        key:        { type: String, required: true, match: KEY },
        names:      { type: i18n(LIMITS.name, true), required: true },
        priceDeltaCents: { type: Number, default: 0, min: -LIMITS.maxDeltaCents, max: LIMITS.maxDeltaCents, validate: Number.isInteger },
        // Foto de esta variante: una de las fotos del plato (images.key). La pone el router, nunca el cliente directo.
        imageKey:   { type: String, match: IMAGE_KEY, default: null },
    },
    { _id: false }
);
// Grupo de opciones: "Punto de la carne" (elegir 1), "Extras" (0 a 3)
const GroupSchema = new mongoose.Schema(
    {
        key:     { type: String, required: true, match: KEY },
        names:   { type: i18n(LIMITS.name, true), required: true },
        min:     { type: Number, default: 0, min: 0, max: LIMITS.options, validate: Number.isInteger },
        max:     { type: Number, default: 1, min: 1, max: LIMITS.options, validate: Number.isInteger },
        options: { type: [OptionSchema], validate: (v) => v.length >= 1 && v.length <= LIMITS.options },
    },
    { _id: false }
);

const ImageSchema = new mongoose.Schema(
    {
        key:      { type: String, match: IMAGE_KEY }, // las fotos viejas (una sola por plato) no lo tienen
        publicId: { type: String, required: true, maxlength: 200 },
        version:  { type: Number, required: true },
        format:   { type: String, enum: ["jpg", "png", "webp"], required: true },
        width:    { type: Number },
        height:   { type: Number },
    },
    { _id: false }
);

const MenuCategorySchema = new mongoose.Schema(
    {
        tenantId: { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, index: true, immutable: true },
        names:    { type: i18n(LIMITS.name, true), required: true },
        position: { type: Number, default: 0, min: 0 },
        active:   { type: Boolean, default: true },
        createdBy: { type: String, required: true, immutable: true },
    },
    { timestamps: true, versionKey: false }
);

const MenuItemSchema = new mongoose.Schema(
    {
        tenantId:   { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, index: true, immutable: true },
        categoryId: { type: mongoose.Schema.Types.ObjectId, ref: "MenuCategory", required: true, index: true },
        names:        { type: i18n(LIMITS.name, true), required: true },
        descriptions: { type: i18n(LIMITS.description, false), default: () => ({}) },

        priceCents: { type: Number, required: true, min: 0, max: LIMITS.maxPriceCents, validate: Number.isInteger },
        course:     { type: String, enum: COURSES, default: "principal" },
        station:    { type: String, enum: STATIONS, default: "cocina" },

        allergens: { type: [{ type: String, enum: ALLERGENS }], default: [] },
        diet: {
            vegetarian: { type: Boolean, default: false },
            vegan:      { type: Boolean, default: false },
            glutenFree: { type: Boolean, default: false }, // "sin TACC" en Argentina
        },
        modifierGroups: { type: [GroupSchema], default: [], validate: (v) => v.length <= LIMITS.groups },

        // Fotos del plato (hasta 5) y la portada. "image" es una copia de la portada:
        // es lo que leen la sala y la carta online, así no cambia nada para ellas.
        images:    { type: [ImageSchema], default: [], validate: (v) => v.length <= LIMITS.images },
        image:     { type: ImageSchema, default: null },
        branchIds: { type: [{ type: mongoose.Schema.Types.ObjectId, ref: "Branch" }], default: [] },
        active:    { type: Boolean, default: true },
        // Agotado en estos locales: lo marca cocina o barra desde su pantalla (por local) y se
        // desmarca igual. Mientras esté acá, en ese local no se puede pedir.
        soldOutIn: { type: [{ type: mongoose.Schema.Types.ObjectId, ref: "Branch" }], default: [] },
        position:  { type: Number, default: 0, min: 0 },
        createdBy: { type: String, required: true, immutable: true },
        updatedBy: { type: String, default: null },
    },
    { timestamps: true, versionKey: false }
);
MenuItemSchema.index({ tenantId: 1, categoryId: 1, position: 1 });

module.exports = {
    MenuCategory: mongoose.model("MenuCategory", MenuCategorySchema),
    MenuItem: mongoose.model("MenuItem", MenuItemSchema),
    LANGUAGES, ALLERGENS, COURSES, STATIONS, LIMITS, IMAGE_KEY,
};