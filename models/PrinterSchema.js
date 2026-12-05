const mongoose = require("mongoose");

// ─────────────────────────────────────────────────────────────────────────────
// Comandera de un local (Epson TM-m30III con Server Direct Print).
// El dueño la da de alta desde su perfil: el back genera una clave al azar que
// va dentro de la URL de Server Direct Print y se muestra UNA sola vez.
// Acá se guarda solo su hash (SHA-256: la clave tiene 256 bits al azar, no hace
// falta scrypt) y los primeros caracteres para reconocerla en el panel.
// Cada impresora pertenece a UN local: los trabajos de otro local nunca le llegan.
// ─────────────────────────────────────────────────────────────────────────────
const STATIONS = ["general", "cocina", "barra", "caja"];
const MODELS = ["TM-m30III"];
const MAX_PER_BRANCH = 10;

const PrinterSchema = new mongoose.Schema(
    {
        tenantId: { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, index: true, immutable: true },
        branchId: { type: mongoose.Schema.Types.ObjectId, ref: "Branch", required: true, index: true, immutable: true },

        name:    { type: String, required: true, trim: true, minlength: 2, maxlength: 60 },
        station: { type: String, enum: STATIONS, default: "general" },
        // Plantas que atiende (keys del plano). Vacío = todas las plantas del local.
        floorKeys: {
            type: [{ type: String, match: /^[a-z0-9-]{1,24}$/ }],
            default: [],
            validate: { validator: (v) => v.length <= 5, message: "Máximo 5 plantas" },
        },
        // Principal: si en una planta hay dos de la misma estación, las comandas van a esta
        primary: { type: Boolean, default: false },
        model:   { type: String, enum: MODELS, default: "TM-m30III" },

        keyHash:   { type: String, required: true, select: false }, // hex de SHA-256
        keyPrefix: { type: String, required: true, maxlength: 8 },  // para mostrar: "a1b2c3…"
        keyRotatedAt: { type: Date, default: null },

        status:    { type: String, enum: ["active", "revoked"], default: "active", index: true },
        revokedAt: { type: Date, default: null },

        // Los completa el endpoint de Server Direct Print cuando la impresora consulta
        lastSeenAt: { type: Date, default: null },
        lastJobAt:  { type: Date, default: null },
        failedJobs: { type: Number, default: 0, min: 0 },

        createdBy: { type: String, required: true, immutable: true },
    },
    {
        timestamps: true,
        versionKey: false,
        toJSON:   { transform: (_d, ret) => { delete ret.keyHash; return ret; } },
        toObject: { transform: (_d, ret) => { delete ret.keyHash; return ret; } },
    }
);

PrinterSchema.index({ tenantId: 1, branchId: 1, name: 1 }, { unique: true });

module.exports = mongoose.model("Printer", PrinterSchema);
module.exports.STATIONS = STATIONS;
module.exports.MODELS = MODELS;
module.exports.MAX_PER_BRANCH = MAX_PER_BRANCH;