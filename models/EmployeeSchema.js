const mongoose = require("mongoose");

// Empleado de un restaurante.
// - admin, encargado y repartidor tienen cuenta de Firebase (firebaseUid).
// - camarero, cocina y barra NO: trabajan en un dispositivo vinculado del local
//   y se identifican con su signPin en cada acción.
// Nunca se borran (romperían la auditoría): se desactivan con active = false.
const EMPLOYEE_ROLES = ["admin", "encargado", "caja", "camarero", "cocina", "barra", "repartidor"];
const ROLES_WITH_ACCOUNT = ["admin", "encargado", "repartidor"];

const EmployeeSchema = new mongoose.Schema(
    {
        tenantId:  { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, index: true, immutable: true },
        branchIds: {
            type: [{ type: mongoose.Schema.Types.ObjectId, ref: "Branch" }],
            default: [],
            validate: { validator: (v) => v.length <= 20, message: "Máximo 20 locales" },
        },

        name: { type: String, required: true, trim: true, minlength: 2, maxlength: 80 },
        role: { type: String, enum: EMPLOYEE_ROLES, required: true, index: true },

        firebaseUid: {
            type: String,
            default: null,
            match: /^[A-Za-z0-9_-]{1,128}$/,
            validate: {
                validator: function (v) {
                    // Los roles con cuenta la necesitan; los de sala no la tienen
                    return ROLES_WITH_ACCOUNT.includes(this.role) ? !!v : v === null;
                },
                message: "firebaseUid no corresponde a este rol",
            },
        },

        // ── signPin ──────────────────────────────────────────────────────────
        // Solo el hash (scrypt + pepper, formato de utils/signPin). select:false:
        // nunca viaja en una consulta salvo que se pida explícitamente.
        signPinHash:    { type: String, default: null, select: false },
        pinFailedCount: { type: Number, default: 0, min: 0 },
        pinLockedUntil: { type: Date, default: null },
        pinUpdatedAt:   { type: Date, default: null },

        active:        { type: Boolean, default: true, index: true },
        deactivatedAt: { type: Date, default: null },
        createdBy:     { type: String, required: true, immutable: true }, // uid de quien lo creó
    },
    {
        timestamps: true,
        versionKey: false,
        // Aunque alguien haga .select("+signPinHash"), nunca sale en un res.json()
        toJSON:   { transform: (_doc, ret) => { delete ret.signPinHash; return ret; } },
        toObject: { transform: (_doc, ret) => { delete ret.signPinHash; return ret; } },
    }
);

// Un usuario de Firebase es empleado una sola vez por restaurante
EmployeeSchema.index(
    { tenantId: 1, firebaseUid: 1 },
    { unique: true, partialFilterExpression: { firebaseUid: { $type: "string" } } }
);
EmployeeSchema.index({ tenantId: 1, branchIds: 1, active: 1 });

// Un solo dueño (el cliente que pagó): la base rechaza un segundo admin activo.
// Para cambiarlo, el superadmin da de baja al actual (active: false) y crea el nuevo.
EmployeeSchema.index(
    { tenantId: 1, role: 1 },
    { unique: true, partialFilterExpression: { role: "admin", active: true }, name: "un_solo_dueno" }
);

module.exports = mongoose.model("Employee", EmployeeSchema);
module.exports.EMPLOYEE_ROLES = EMPLOYEE_ROLES;
module.exports.ROLES_WITH_ACCOUNT = ROLES_WITH_ACCOUNT;