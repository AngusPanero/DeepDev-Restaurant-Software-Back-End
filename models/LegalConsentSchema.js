const mongoose = require("mongoose");

// ═══════════════════════════════════════════════════════════════════════════════
//  VERSIONES DE LOS DOCUMENTOS LEGALES
//  Tienen que coincidir con las del front:
//    terms   → TERMS_VERSION   (legal/TerminosCondiciones.tsx)
//    privacy → PRIVACY_VERSION (legal/PoliticaPrivacidad.tsx)
//    cookies → COOKIES_VERSION (legal/PoliticaCookies.tsx)
//  Si cambiás un texto: subí la versión en el .tsx Y acá. Desde ese momento el
//  registro, el contacto y el envío de documentación exigen la versión nueva, y
//  a los usuarios logueados se les pide aceptarla otra vez (/legal/status).
// ═══════════════════════════════════════════════════════════════════════════════
const LEGAL_DOCUMENTS = {
    cookies: { version: "2.0", url: "https://www.deepdev.com.ar/policy-cookies" },
    privacy: { version: "2.0", url: "https://www.deepdev.com.ar/policy-privacy" },
    terms:   { version: "2.0", url: "https://www.deepdev.com.ar/policy-terms" },
};
const LEGAL_TYPES = Object.keys(LEGAL_DOCUMENTS);

const acceptedDocumentSchema = new mongoose.Schema(
    {
        type: {
            type: String,
            enum: LEGAL_TYPES,
            required: true,
        },
        version: { type: String, required: true },
        url: { type: String, required: true },
    },
    { _id: false }
);

const legalConsentSchema = new mongoose.Schema(
    {
        uid: {
            type: String,
            required: true,
            index: true,
            immutable: true,
        },
        email: {
            type: String,
            required: true,
            lowercase: true,
            trim: true,
            immutable: true,
        },
        documents: {
            type: [acceptedDocumentSchema],
            required: true,
            immutable: true,
            validate: {
                validator: (docs) => Array.isArray(docs) && docs.length > 0,
                message: "At least one legal document is required",
            },
        },
        accepted: {
            type: Boolean,
            required: true,
            immutable: true,
        },
        // Dónde se dio el consentimiento
        source: {
            type: String,
            enum: ["register", "reaccept", "onboarding"],
            default: "register",
            immutable: true,
        },
        ip: { type: String, default: null, immutable: true },
        userAgent: { type: String, default: null, immutable: true },
        acceptedAt: {
            type: Date,
            default: Date.now,
            immutable: true,
        },
    },
    {
        timestamps: true,
        versionKey: false,
    }
);

// Último consentimiento de un usuario, rápido
legalConsentSchema.index({ uid: 1, acceptedAt: -1 });

const LegalConsent = mongoose.model("LegalConsent", legalConsentSchema);

// ─── Helpers ─────────────────────────────────────────────────────────────────

// Versiones vigentes en formato simple: { terms: "2.0", privacy: "2.0", cookies: "2.0" }
const currentLegalVersions = () =>
    Object.fromEntries(LEGAL_TYPES.map((t) => [t, LEGAL_DOCUMENTS[t].version]));

// Documentos vigentes en el formato que guarda el modelo
const currentLegalDocuments = () =>
    LEGAL_TYPES.map((type) => ({ type, version: LEGAL_DOCUMENTS[type].version, url: LEGAL_DOCUMENTS[type].url }));

/**
 * Compara las versiones que mandó el front con las vigentes.
 * Devuelve la lista de documentos desactualizados ([] = todo al día).
 * Solo acepta strings: un objeto con $ne o cualquier otro tipo cuenta como desactualizado.
 */
function outdatedLegal(sent) {
    const src = sent && typeof sent === "object" && !Array.isArray(sent) ? sent : {};
    return LEGAL_TYPES.filter((t) => typeof src[t] !== "string" || src[t] !== LEGAL_DOCUMENTS[t].version);
}

/** Guarda una aceptación con las versiones vigentes. */
function recordConsent({ uid, email, source, ip = null, userAgent = null }) {
    return LegalConsent.create({
        uid,
        email,
        documents: currentLegalDocuments(),
        accepted: true,
        source,
        ip: ip ? String(ip).slice(0, 100) : null,
        userAgent: userAgent ? String(userAgent).slice(0, 300) : null,
    });
}

/** Qué documentos tiene que volver a aceptar un usuario (según su último consentimiento). */
async function legalStatus(uid) {
    const last = await LegalConsent.findOne({ uid, accepted: true }).sort({ acceptedAt: -1 }).lean();
    const accepted = Object.fromEntries((last?.documents || []).map((d) => [d.type, d.version]));
    const outdated = LEGAL_TYPES.filter((t) => accepted[t] !== LEGAL_DOCUMENTS[t].version);
    return { upToDate: outdated.length === 0, outdated, current: currentLegalVersions(), acceptedAt: last?.acceptedAt || null };
}

module.exports = {
    LegalConsent,
    LEGAL_DOCUMENTS,
    LEGAL_TYPES,
    currentLegalVersions,
    currentLegalDocuments,
    outdatedLegal,
    recordConsent,
    legalStatus,
};