const mongoose = require("mongoose");

// ─────────────────────────────────────────────────────────────────────────────
// Cliente registrado (cuenta de Firebase con rol "cliente") y su tarjeta del
// club de fidelización. Uno por cuenta: uid único y SIEMPRE sacado del token
// verificado, nunca del body. Cada instalación es un solo restaurante, así que
// el club es de todo el restaurante (vale en todos sus locales).
//
// Saldos (sellos, puntos) solo se mueven con operaciones atómicas ($inc con
// condición) desde loyaltyRouter; cada movimiento queda en LoyaltyLedger.
// Teléfono único entre clientes activos: frena las cuentas repetidas para
// cobrar varias veces el cupón de bienvenida.
// ─────────────────────────────────────────────────────────────────────────────
const LANGS = ["es-AR", "es-ES", "de-CH", "en"];
const MARKETING = ["none", "confirmed", "unsubscribed"];

const CustomerSchema = new mongoose.Schema(
    {
        uid:   { type: String, required: true, immutable: true, maxlength: 128 },
        email: { type: String, required: true, lowercase: true, trim: true, maxlength: 254 },
        status: { type: String, enum: ["active", "deleted"], default: "active" },

        // ── Datos personales (formulario del dashboard) ──────────────────────
        firstName: { type: String, trim: true, maxlength: 60, default: "" },
        lastName:  { type: String, trim: true, maxlength: 80, default: "" },
        phone:     { type: String, trim: true, maxlength: 16, default: null }, // E.164 normalizado (+41791234567)
        // Huella del teléfono (HMAC con un secreto del servidor): queda aunque borre la cuenta,
        // así una cuenta nueva con el mismo teléfono no cobra otra vez la bienvenida. No es reversible.
        phoneHash: { type: String, maxlength: 64, default: null, select: false },
        // Cumpleaños sin año (no hace falta saber la edad). Se carga una sola vez:
        // si se pudiera cambiar, cambiarían la fecha para cobrar el cupón varias veces.
        birthday: {
            type: new mongoose.Schema({
                day:   { type: Number, min: 1, max: 31, required: true, validate: Number.isInteger },
                month: { type: Number, min: 1, max: 12, required: true, validate: Number.isInteger },
            }, { _id: false }),
            default: null,
        },
        birthdaySetAt: { type: Date, default: null },
        language: { type: String, enum: LANGS, default: "es-ES" },

        // ── Club ─────────────────────────────────────────────────────────────
        club: {
            joined:        { type: Boolean, default: false },
            joinedAt:      { type: Date, default: null },
            termsVersion:  { type: String, maxlength: 20, default: null },
            termsIp:       { type: String, maxlength: 64, default: null },
        },
        stamps:      { type: Number, default: 0, min: 0, validate: Number.isInteger },
        stampsCycle: { type: Number, default: 0, min: 0, validate: Number.isInteger }, // premios de sellos ganados
        lastStampDay: { type: String, maxlength: 10, default: null },                // YYYY-MM-DD en la zona del local
        // Puede quedar negativo por una devolución de algo ya canjeado: bloquea canjes hasta recuperarse
        points:      { type: Number, default: 0, validate: Number.isInteger },
        visits:      { type: Number, default: 0, min: 0, validate: Number.isInteger },
        lifetimeSpendCents: { type: Number, default: 0, min: 0, validate: Number.isInteger }, // para los niveles (2ª etapa)
        lastVisitAt: { type: Date, default: null },

        // Cupones automáticos ya emitidos (además del índice único de cada cupón)
        welcomeIssuedAt:  { type: Date, default: null },
        lastBirthdayYear: { type: Number, default: null },
        lastWinbackAt:    { type: Date, default: null },

        // ── Mails del club ───────────────────────────────────────────────────
        // Al unirse acepta cookies, privacidad y términos, y con eso recibe los mails
        // del club (confirmed). Cada cambio queda en LegalConsent (source club / marketing).
        // El link de baja de los mails va firmado (HMAC) con un secreto del servidor.
        marketing: {
            status:        { type: String, enum: MARKETING, default: "none" },
            confirmedAt:   { type: Date, default: null },
            confirmIp:     { type: String, maxlength: 64, default: null },
            unsubscribedAt:{ type: Date, default: null },
        },
        deletedAt: { type: Date, default: null },
    },
    { timestamps: true, versionKey: false }
);

CustomerSchema.index({ uid: 1 }, { unique: true, name: "un_cliente_por_cuenta" });
CustomerSchema.index(
    { phone: 1 },
    { unique: true, name: "telefono_unico", partialFilterExpression: { status: "active", phone: { $type: "string" } } }
);
CustomerSchema.index({ "club.joined": 1, "birthday.month": 1, "birthday.day": 1 });
CustomerSchema.index({ "club.joined": 1, lastVisitAt: 1 });
CustomerSchema.index({ phoneHash: 1 }, { sparse: true });

module.exports = mongoose.model("Customer", CustomerSchema);
module.exports.LANGS = LANGS;
module.exports.MARKETING = MARKETING;