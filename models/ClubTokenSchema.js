const mongoose = require("mongoose");

// ─────────────────────────────────────────────────────────────────────────────
// QR del club que muestra el cliente en su dashboard. Dura 2 minutos y sirve
// UNA vez: al escanearlo queda usado (una captura reenviada ya no sirve).
// Solo se guardan hashes: ni el token del QR ni el código corto quedan en la
// base en claro. El QR no lleva el id del cliente.
// Un solo QR vivo por cliente: generar uno nuevo borra los anteriores sin usar.
// Mongo los borra solos al vencer (TTL), así la colección no crece.
// ─────────────────────────────────────────────────────────────────────────────
const TTL_MS = 2 * 60 * 1000;

const ClubTokenSchema = new mongoose.Schema(
    {
        tenantId:   { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, immutable: true },
        customerId: { type: mongoose.Schema.Types.ObjectId, ref: "Customer", required: true, immutable: true },
        tokenHash:  { type: String, required: true, maxlength: 64, immutable: true }, // sha256 del token del QR
        codeHash:   { type: String, required: true, maxlength: 64, immutable: true }, // sha256 del código corto
        expiresAt:  { type: Date, required: true, immutable: true },
        usedAt:     { type: Date, default: null },
        usedBy:     { type: mongoose.Schema.Types.ObjectId, ref: "Device", default: null },
    },
    { versionKey: false }
);

ClubTokenSchema.index({ tokenHash: 1 }, { unique: true });
ClubTokenSchema.index({ codeHash: 1 }, { unique: true });
ClubTokenSchema.index({ customerId: 1 });
// Se borra un rato después de vencer (queda unos minutos por si hay que auditar un uso)
ClubTokenSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 10 * 60 });

module.exports = mongoose.model("ClubToken", ClubTokenSchema);
module.exports.TTL_MS = TTL_MS;