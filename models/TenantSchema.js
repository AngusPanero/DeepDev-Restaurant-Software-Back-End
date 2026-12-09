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

// ─── Programa de fidelización (módulo "fidelizacion") ─────────────────────────
// Lo configura el DUEÑO desde su panel (loyaltyRouter, con su clave de firma);
// el superadmin solo activa el módulo. Cada función tiene su interruptor.
// Montos siempre en céntimos y enteros. Las tasas se guardan como enteros para
// no arrastrar decimales: earnPerUnitCenti = centésimas de punto por cada unidad
// de moneda (0,5 punto por CHF → 50); pointValueMilli = milésimas de moneda que
// vale un punto (0,05 CHF → 50). Validado acá Y con zod en el router.
const intIn = (min, max) => ({ type: Number, min, max, validate: Number.isInteger });
const nullableInt = (min, max) => ({ type: Number, min, max, default: null, validate: { validator: (v) => v === null || Number.isInteger(v), message: "Entero" } });

// Premio o cupón: un % (con tope opcional), un monto fijo o un producto de la carta
const RewardSchema = new mongoose.Schema(
    {
        type:       { type: String, enum: ["percent", "fixed", "item"], default: "percent" },
        percent:    { ...intIn(1, 100), default: 10 },
        capCents:   nullableInt(1, 100_000_00),        // null = sin tope de reintegro
        fixedCents: { ...intIn(1, 100_000_00), default: 500 },
        menuItemId: { type: mongoose.Schema.Types.ObjectId, ref: "MenuItem", default: null },
        itemName:   { type: String, trim: true, maxlength: 80, default: "" }, // foto del nombre al guardar
    },
    { _id: false }
);
const MailCouponSchema = (extra) => new mongoose.Schema(
    {
        enabled:       { type: Boolean, default: false },
        reward:        { type: RewardSchema, default: () => ({}) },
        minSpendCents: { ...intIn(0, 100_000_00), default: 0 },
        ...extra,
    },
    { _id: false }
);
const LoyaltySchema = new mongoose.Schema(
    {
        clubName: { type: String, trim: true, maxlength: 60, default: "" }, // vacío = "Club {nombre}"
        stamps: {
            enabled:          { type: Boolean, default: false },
            target:           { ...intIn(2, 50), default: 10 },
            minSpendCents:    { ...intIn(0, 100_000_00), default: 0 },
            reward:           { type: RewardSchema, default: () => ({}) },
            rewardValidDays:  nullableInt(1, 730),   // null = el premio no vence
            stampsExpireDays: nullableInt(30, 1095), // null = los sellos no vencen (cuenta desde la última visita)
        },
        points: {
            enabled:            { type: Boolean, default: false },
            earnPerUnitCenti:   { ...intIn(1, 10_000), default: 100 },   // 1 punto por unidad
            pointValueMilli:    { ...intIn(1, 100_000), default: 10 },   // 1 punto = 0,01
            minRedeemPoints:    { ...intIn(1, 1_000_000), default: 100 },
            maxDiscountPercent: { ...intIn(1, 100), default: 20 },
            maxDiscountCents:   nullableInt(1, 100_000_00),
            expireDays:         nullableInt(30, 1095),                   // sin visitas en X días → vencen
        },
        coupons: {
            welcome:  { type: MailCouponSchema({ validDays: { ...intIn(1, 365), default: 30 } }), default: () => ({}) },
            birthday: { type: MailCouponSchema({ validDays: { ...intIn(1, 60), default: 14 }, daysBefore: { ...intIn(0, 30), default: 3 } }), default: () => ({}) },
            winback:  { type: MailCouponSchema({ afterDays: { ...intIn(14, 730), default: 60 }, cooldownDays: { ...intIn(30, 730), default: 90 } }), default: () => ({}) },
        },
        updatedAt: { type: Date, default: null },
    },
    { _id: false }
);

// ─── Horarios y fichaje del personal ──────────────────────────────────────────
// Lo configura SOLO el dueño (scheduleRouter, con su clave de firma). El
// encargado puede gestionar horarios si el dueño lo habilita para su local,
// pero nunca toca esta configuración (fichaje, radio, horas extra).
const SchedulingSchema = new mongoose.Schema(
    {
        enabled:  { type: Boolean, default: false },
        // admin = solo el dueño · admin_encargado = también Caja / Encargado de los locales elegidos
        managers: { type: String, enum: ["admin", "admin_encargado"], default: "admin" },
        managerBranchIds: {
            type: [{ type: mongoose.Schema.Types.ObjectId, ref: "Branch" }],
            default: [],
            validate: { validator: (v) => v.length <= MAX_BRANCHES, message: "Demasiados locales" },
        },
        // Fuera de su turno, Caja / Sala / Cocina / Barra solo ven su horario y fichan
        // (salvo que tengan la entrada fichada). Pueden entrar earlyMin antes del turno.
        offShiftLock: { type: Boolean, default: true },
        earlyMin:     { ...intIn(0, 120), default: 30 },
        clock: {
            enabled:       { type: Boolean, default: false },
            fixedOnly:     { type: Boolean, default: false },     // fichar solo en equipos del local (no en celulares personales)
            radiusM:       { ...intIn(30, 1000), default: 100 },  // distancia máxima al local
            maxAccuracyM:  { ...intIn(10, 500), default: 100 },   // precisión mínima exigida a la ubicación
            graceMin:      { ...intIn(0, 60), default: 5 },       // minutos de tolerancia para llegar tarde
        },
        // Faltantes y horas extra a pagar: solo los ve el dueño, y solo si lo activa
        overtime: { enabled: { type: Boolean, default: false } },
        updatedAt: { type: Date, default: null },
    },
    { _id: false }
)

// ─── Arqueo de caja ───────────────────────────────────────────────────────────
// Lo configura SOLO el dueño (cashRouter, con su clave de firma).
const CashOpeningSchema = new mongoose.Schema(
    {
        branchId:   { type: mongoose.Schema.Types.ObjectId, ref: "Branch", required: true },
        // counted = quien abre cuenta el efectivo · fixed = siempre arranca con un monto fijo
        mode:       { type: String, enum: ["counted", "fixed"], default: "counted" },
        fixedCents: { type: Number, min: 0, max: 100_000_000, default: 0, validate: Number.isInteger },
    },
    { _id: false }
)
const CashSettingsSchema = new mongoose.Schema(
    {
        managers: { type: String, enum: ["admin", "admin_encargado"], default: "admin" },
        managerBranchIds: {
            type: [{ type: mongoose.Schema.Types.ObjectId, ref: "Branch" }], default: [],
            validate: { validator: (v) => v.length <= MAX_BRANCHES, message: "Demasiados locales" },
        },
        openings: { type: [CashOpeningSchema], default: [], validate: { validator: (v) => v.length <= MAX_BRANCHES, message: "Demasiados locales" } },
        // Diferencia de cierre a partir de la cual se pide explicación y se avisa al dueño
        diffAlertCents: { type: Number, min: 0, max: 10_000_000, default: 500, validate: Number.isInteger },
        // Retiros desde este monto necesitan una segunda firma (0 = nunca)
        twoSigCents:    { type: Number, min: 0, max: 100_000_000, default: 20000, validate: Number.isInteger },
        // Mail para los avisos (diferencias, retiros grandes, caja abierta de un día para otro)
        alertEmail:     { type: String, trim: true, lowercase: true, maxlength: 254, default: null, match: /^[^\s@]+@[^\s@]+\.[^\s@]+$/ },
        // Quiénes ven balances desde el equipo (cada uno con su clave de balances, distinta de la de trabajo)
        balanceViewerIds: {
            type: [{ type: mongoose.Schema.Types.ObjectId, ref: "Employee" }], default: [],
            validate: { validator: (v) => v.length <= 50, message: "Demasiadas personas" },
        },
        // No se cierra la caja que recibe el efectivo de sala con mesas abiertas
        blockOpenTables: { type: Boolean, default: true },
        updatedAt: { type: Date, default: null },
    },
    { _id: false }
)

// ─── Tareas del personal ──────────────────────────────────────────────────────
// Las crea el dueño; si lo habilita, también Caja / Encargado de los locales elegidos.
const TasksSettingsSchema = new mongoose.Schema(
    {
        managers: { type: String, enum: ["admin", "admin_encargado"], default: "admin" },
        managerBranchIds: {
            type: [{ type: mongoose.Schema.Types.ObjectId, ref: "Branch" }],
            default: [],
            validate: { validator: (v) => v.length <= MAX_BRANCHES, message: "Demasiados locales" },
        },
        updatedAt: { type: Date, default: null },
    },
    { _id: false }
)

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

        // Programa de fidelización: lo edita el dueño (loyaltyRouter), nunca el alta del superadmin
        loyalty: { type: LoyaltySchema, default: () => ({}) },
        // Candado de los procesos programados de fidelización (varias instancias de Render)
        loyaltyJobLock: { until: { type: Date, default: null }, id: { type: String, default: null } },

        // Horarios y fichaje: lo edita el dueño (scheduleRouter), nunca el alta del superadmin
        scheduling: { type: SchedulingSchema, default: () => ({}) },
        // Tareas: quién las crea (taskRouter, con la clave del dueño)
        tasks: { type: TasksSettingsSchema, default: () => ({}) },
        // Arqueo de caja: quién lo hace, apertura, avisos, quién ve balances (cashRouter)
        cash: { type: CashSettingsSchema, default: () => ({}) },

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