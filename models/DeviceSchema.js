const mongoose = require("mongoose");

// ─────────────────────────────────────────────────────────────────────────────
// Equipo del local (tablet de sala, pantalla de cocina, móvil del camarero).
//
// Ciclo de vida:
//   pending  → el dueño lo dio de alta: hay un código de 6 dígitos (solo su
//              HMAC) que vence en 10 minutos y sirve una vez.
//   active   → la tablet escribió el código, generó su llave (no exportable) y
//              mandó la parte PÚBLICA. El servidor le dio una credencial en una
//              cookie httpOnly; acá se guarda solo su SHA-256.
//   revoked  → el dueño lo revocó: credencial y sesión borradas al instante.
//
// En cada pedido el equipo tiene que presentar la credencial Y firmar con su
// llave privada: una cookie copiada a otra computadora, sin la llave, no sirve.
// Cada equipo pertenece a UN local.
// ─────────────────────────────────────────────────────────────────────────────
const MAX_PER_BRANCH = 30;
const DEVICE_KINDS = ["sala", "caja"];
const B64URL = /^[A-Za-z0-9_-]+$/;

const PublicKeySchema = new mongoose.Schema(
    {
        kty: { type: String, enum: ["EC"], required: true },
        crv: { type: String, enum: ["P-256"], required: true },
        x:   { type: String, required: true, minlength: 43, maxlength: 43, match: B64URL },
        y:   { type: String, required: true, minlength: 43, maxlength: 43, match: B64URL },
    },
    { _id: false }
);

// Empleado que está usando el equipo ahora (uno a la vez: equipo compartido).
// Queda atado al equipo: solo vale con la llave de ESTA tablet. Se corta por
// inactividad (10 min), a las 12 h, al cerrar sesión o al revocar el equipo.
const StaffSessionSchema = new mongoose.Schema(
    {
        employeeId:     { type: mongoose.Schema.Types.ObjectId, ref: "Employee", required: true },
        startedAt:      { type: Date, required: true },
        expiresAt:      { type: Date, required: true },
        lastActivityAt: { type: Date, required: true },
    },
    { _id: false }
);

const DeviceSchema = new mongoose.Schema(
    {
        tenantId: { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, index: true, immutable: true },
        branchId: { type: mongoose.Schema.Types.ObjectId, ref: "Branch", required: true, index: true, immutable: true },
        name:     { type: String, required: true, trim: true, minlength: 2, maxlength: 60 },
        // sala = tablets y móviles de camareros · caja = pantalla principal del local
        // (dashboard de caja: plano + cuenta). En caja solo entran Caja y el dueño.
        kind:     { type: String, enum: DEVICE_KINDS, default: "sala" },
        // false = equipo del local (tablet fija, caja) · true = celular personal de un empleado.
        // Si el dueño activa "fichar solo en equipos del local", en los personales no se ficha.
        personal: { type: Boolean, default: false },

        status: { type: String, enum: ["pending", "active", "revoked"], default: "pending", index: true },

        // Emparejamiento (solo mientras está pending)
        pairingCodeHash:  { type: String, default: null, select: false },
        pairingExpiresAt: { type: Date, default: null },

        // Credenciales del equipo (solo hashes y la llave PÚBLICA)
        credHash:     { type: String, default: null, select: false },
        publicKeyJwk: { type: PublicKeySchema, default: undefined, select: false },
        pairedAt:     { type: Date, default: null },
        userAgent:    { type: String, default: null, maxlength: 200 },

        staffSession: { type: StaffSessionSchema, default: null, select: false },

        lastSeenAt: { type: Date, default: null },
        // Última operación sin internet que subió (numeración propia del equipo: los saltos
        // delatan operaciones perdidas o datos borrados). Ver modo sin internet.
        opSeq: { type: Number, default: 0, min: 0, validate: Number.isInteger },
        revokedAt:  { type: Date, default: null },
        createdBy:  { type: String, required: true, immutable: true },
    },
    {
        timestamps: true,
        versionKey: false,
        toJSON:   { transform: (_d, r) => { delete r.pairingCodeHash; delete r.credHash; delete r.staffSession; return r; } },
        toObject: { transform: (_d, r) => { delete r.pairingCodeHash; delete r.credHash; delete r.staffSession; return r; } },
    }
);

// Un código pendiente no se puede repetir (si sale igual, se genera otro)
DeviceSchema.index({ pairingCodeHash: 1 }, { unique: true, partialFilterExpression: { pairingCodeHash: { $type: "string" } } });
DeviceSchema.index({ credHash: 1 }, { unique: true, partialFilterExpression: { credHash: { $type: "string" } } });
DeviceSchema.index({ tenantId: 1, branchId: 1, name: 1 });

module.exports = mongoose.model("Device", DeviceSchema);
module.exports.DEVICE_KINDS = DEVICE_KINDS;
module.exports.MAX_PER_BRANCH = MAX_PER_BRANCH;