const mongoose = require("mongoose");

// ─────────────────────────────────────────────────────────────────────────────
// El restaurante de ESTA instalación. Cada cliente tiene su propia instalación
// (back, base, Firebase y dominio), así que acá hay un solo documento:
// lo garantiza el índice único sobre `singleton` (un segundo alta da 11000 → 409).
// Lo crea y lo edita SOLO el superadmin. Las rutas arman el documento a mano
// desde una lista blanca: nunca Tenant.create(req.body) ni $set: req.body.
// ─────────────────────────────────────────────────────────────────────────────

// Lo que compró: "web" = landing + software por navegador; "web_app" = además
// las apps de cliente y repartidor en las tiendas.
const PRODUCTS = ["web", "web_app"];
// Módulos del software. Multi-local no es un módulo: lo define maxBranches.
const MODULES = ["sala", "cocina", "pedidos_online", "delivery", "reservas", "fidelizacion"];
const COUNTRIES = ["ES", "CH", "AR"];
// Moneda esperada por país: la moneda real sale de la variable CURRENCY del
// servidor (como en el router de Stripe) y el alta se rechaza si no coinciden.
const CURRENCY_BY_COUNTRY = { ES: "EUR", CH: "CHF", AR: "ARS" };
const MAX_BRANCHES = 20; // mismo tope que los locales que entran en el token

const TenantSchema = new mongoose.Schema(
    {
        // Siempre "main": con el índice único no puede existir un segundo restaurante
        singleton: { type: String, default: "main", enum: ["main"], immutable: true },

        name:      { type: String, required: true, trim: true, minlength: 2, maxlength: 120 },
        legalName: { type: String, trim: true, maxlength: 160, default: null },
        country:   { type: String, enum: COUNTRIES, required: true, immutable: true },
        contactEmail: {
            type: String,
            trim: true,
            lowercase: true,
            maxlength: 254,
            match: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
            required: true,
        },

        product: { type: String, enum: PRODUCTS, required: true },
        modules: {
            type: [{ type: String, enum: MODULES }],
            default: ["sala", "cocina"],
            validate: { validator: (v) => v.length <= MODULES.length, message: "Demasiados módulos" },
        },

        // Locales comprados (1 = un local; más de 1 = multi-local, con su propio precio).
        // branchCount lleva los locales creados y solo se mueve con operaciones atómicas.
        maxBranches: { type: Number, min: 1, max: MAX_BRANCHES, default: 1 },
        branchCount: { type: Number, min: 0, max: MAX_BRANCHES, default: 0 },

        // Desactivado por el superadmin (acuerdo puntual con el cliente): nadie del
        // restaurante entra y la web de pedidos muestra "cerrado temporalmente".
        status:         { type: String, enum: ["active", "disabled"], default: "active", index: true },
        disabledReason: { type: String, trim: true, maxlength: 200, default: null },
        disabledAt:     { type: Date, default: null },

        createdBy: { type: String, required: true, immutable: true }, // uid del superadmin
    },
    { timestamps: true, versionKey: false }
);

TenantSchema.index({ singleton: 1 }, { unique: true });

// ─── Reserva atómica de un local ─────────────────────────────────────────────
// Suma 1 a branchCount SOLO si todavía queda lugar (branchCount < maxBranches),
// en la misma operación. Dos altas en paralelo con un solo lugar libre: una
// pasa y la otra recibe null. Si después falla la creación del local, se libera.
TenantSchema.statics.reserveBranchSlot = function (tenantId) {
    return this.findOneAndUpdate(
        { _id: tenantId, status: "active", $expr: { $lt: ["$branchCount", "$maxBranches"] } },
        { $inc: { branchCount: 1 } },
        { returnDocument: "after" }
    ).lean();
};

TenantSchema.statics.releaseBranchSlot = function (tenantId) {
    return this.updateOne({ _id: tenantId, branchCount: { $gt: 0 } }, { $inc: { branchCount: -1 } });
};

// Moneda de esta instalación (validada al arrancar en index.js)
const serverCurrency = () => String(process.env.CURRENCY || "").trim().toUpperCase();

module.exports = mongoose.model("Tenant", TenantSchema);
module.exports.PRODUCTS = PRODUCTS;
module.exports.MODULES = MODULES;
module.exports.COUNTRIES = COUNTRIES;
module.exports.CURRENCY_BY_COUNTRY = CURRENCY_BY_COUNTRY;
module.exports.MAX_BRANCHES = MAX_BRANCHES;
module.exports.serverCurrency = serverCurrency;