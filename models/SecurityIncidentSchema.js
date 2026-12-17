const mongoose = require("mongoose");

// Registro de intentos de acceso no autorizado a zonas protegidas.
// Nunca se guarda el token ni la contraseña: solo datos para identificar al autor.
// Para sumar otra zona protegida en el futuro, agregala a los dos enum
// (y a PROTECTED_ZONES en authRouter).
const ZONES = ["admin", "superadmin", "sistema"];
const TYPES = ["unauthorized-admin-access", "unauthorized-superadmin-access", "unauthorized-sistema-access"];
const RETENTION_SECONDS = 60 * 60 * 24 * 365; // 1 año (RGPD: no se guardan para siempre)

const SecurityIncidentSchema = new mongoose.Schema(
    {
        type: { type: String, enum: TYPES, default: "unauthorized-admin-access", index: true },
        zone: { type: String, enum: ZONES, default: "admin", index: true },

        // ── Quién ────────────────────────────────────────────────────────────
        uid:              { type: String, required: true, index: true },
        email:            { type: String, default: null, index: true },
        emailVerified:    { type: Boolean, default: null },
        accountCreatedAt: { type: Date, default: null },
        lastSignInAt:     { type: Date, default: null },

        // ── Desde dónde ──────────────────────────────────────────────────────
        ip:             { type: String, default: null, index: true },
        ipChain:        { type: String, default: null }, // x-forwarded-for completo
        country:        { type: String, default: null }, // cf-ipcountry (Cloudflare)
        userAgent:      { type: String, default: null },
        acceptLanguage: { type: String, default: null },
        referer:        { type: String, default: null },
        origin:         { type: String, default: null },

        // ── Qué intentó ──────────────────────────────────────────────────────
        method:        { type: String, default: null },
        endpoint:      { type: String, default: null }, // endpoint que lo detectó
        attemptedPath: { type: String, default: null }, // ruta del front (/superadmin, /sistema)
        attemptedTab:  { type: String, default: null },

        // ── Qué decía su token firmado (la verdad del servidor) ──────────────
        tokenClaims: {
            admin:  { type: Boolean, default: false },
            banned: { type: Boolean, default: false },
            role:   { type: String, default: null, maxlength: 20 }, // cliente, admin (dueño), encargado...
        },
        signInProvider: { type: String, default: null },
        tokenIssuedAt:  { type: Date, default: null },
        tokenAuthTime:  { type: Date, default: null },

        // ── Respuesta del sistema ────────────────────────────────────────────
        actionTaken: {
            type: String,
            enum: ["banned", "already-banned", "ban-failed", "skipped-admin"],
            default: "banned",
        },
        actionError: { type: String, default: null },
        // Sin "index: true" acá: el índice de este campo es el TTL de abajo
        detectedAt:  { type: Date, default: Date.now },
    },
    { timestamps: true }
);

// Se borran solos al año (y sirve como índice para ordenar por fecha)
SecurityIncidentSchema.index({ detectedAt: 1 }, { expireAfterSeconds: RETENTION_SECONDS });

module.exports = mongoose.model("SecurityIncident", SecurityIncidentSchema);
module.exports.ZONES = ZONES;
module.exports.TYPES = TYPES;