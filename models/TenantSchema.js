const mongoose = require("mongoose");

// Restaurante (cliente de DeepDev). Un tenant puede tener varios locales (Branch).
// Lo crea y lo edita SOLO el superadmin. Las rutas toman campos de una lista
// blanca: nunca Tenant.create(req.body) ni $set: req.body.
const PLANS = ["web", "web_app"];
const MODULES = ["sala", "cocina", "pedidos_online", "delivery", "reservas", "fidelizacion", "multi_local"];
const COUNTRIES = ["ES", "CH", "AR"];

const TenantSchema = new mongoose.Schema(
    {
        name:      { type: String, required: true, trim: true, minlength: 2, maxlength: 120 },
        legalName: { type: String, trim: true, maxlength: 160, default: null },
        country:   { type: String, enum: COUNTRIES, required: true },
        // Mail de contacto del restaurante (también el del admin dueño)
        contactEmail: {
            type: String,
            trim: true,
            lowercase: true,
            maxlength: 254,
            match: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
            required: true,
        },

        plan:    { type: String, enum: PLANS, required: true },
        modules: {
            type: [{ type: String, enum: MODULES }],
            default: ["sala", "cocina"],
            validate: { validator: (v) => v.length <= MODULES.length, message: "Demasiados módulos" },
        },

        // suspendido = falta de pago: el back corta el acceso de todos sus usuarios
        status: { type: String, enum: ["active", "suspended"], default: "active", index: true },

        // Acceso de soporte de DeepDev: solo si el admin del restaurante lo habilitó
        supportAccess: {
            enabled:   { type: Boolean, default: false },
            grantedBy: { type: String, default: null }, // uid del admin que lo habilitó
            until:     { type: Date, default: null },   // vence solo
        },

        createdBy: { type: String, required: true, immutable: true }, // uid del superadmin
    },
    { timestamps: true, versionKey: false }
);

TenantSchema.index({ contactEmail: 1 });

module.exports = mongoose.model("Tenant", TenantSchema);
module.exports.PLANS = PLANS;
module.exports.MODULES = MODULES;
module.exports.COUNTRIES = COUNTRIES;