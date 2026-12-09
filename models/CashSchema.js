const mongoose = require("mongoose")

// ─────────────────────────────────────────────────────────────────────────────
// Arqueo de caja.
//
//   CashSession    un turno de caja de un equipo de tipo Caja: apertura (contada o
//                  monto fijo), cierre CIEGO (quien cierra cuenta sin ver cuánto
//                  debería haber), diferencia, lo que queda para el próximo turno.
//   CashMovement   gasto, retiro, ingreso o propinas pagadas en efectivo; y los
//                  ajustes que el dueño hace después del cierre. Firmado por quien
//                  lo carga (y por una segunda persona en los retiros grandes).
//                  No se borra: se anula con motivo y queda.
//   BalanceUnlock  la vista de balances abierta en un equipo con la clave de
//                  balances de una persona (10 minutos; solo el hash del token).
//
// Montos en la unidad mínima de la moneda (céntimos), siempre enteros y positivos:
// el tipo de movimiento decide si suma o resta, nunca un número que mande la pantalla.
// Lo que "tendría que haber" lo calcula el servidor al cerrar y no viaja antes.
// ─────────────────────────────────────────────────────────────────────────────
const MAX_CENTS = 100_000_000 // un millón por operación
const MOVEMENT_TYPES = ["expense", "withdrawal", "income", "tip_payout", "adjustment_in", "adjustment_out"]
const EXPENSE_CATEGORIES = ["proveedores", "insumos", "limpieza", "mantenimiento", "personal", "servicios", "otros"]
const oid = mongoose.Schema.Types.ObjectId
const cents = (min = 0) => ({ type: Number, min, max: MAX_CENTS, validate: { validator: (v) => v === null || Number.isInteger(v), message: "Céntimos enteros" } })

const ActorSchema = new mongoose.Schema(
    { id: { type: oid, default: null }, name: { type: String, maxlength: 80, default: "" }, role: { type: String, maxlength: 20, default: "" } },
    { _id: false }
)
// Conteo por billetes y monedas (opcional): valor en céntimos y cantidad
const DenomSchema = new mongoose.Schema(
    { valueCents: { ...cents(1), required: true }, qty: { type: Number, min: 0, max: 100000, required: true, validate: Number.isInteger } },
    { _id: false }
)
// Foto de lo cobrado en el turno (se guarda al cerrar: el balance no cambia si después se toca un cobro)
const TotalsSchema = new mongoose.Schema(
    {
        cashInCents:      { ...cents(), default: 0 },   // cobros en efectivo (importe + propina)
        cashRefundCents:  { ...cents(), default: 0 },   // devoluciones en efectivo
        cardCents:        { ...cents(), default: 0 },
        qrCents:          { ...cents(), default: 0 },
        otherCents:       { ...cents(), default: 0 },
        tipCashCents:     { ...cents(), default: 0 },
        tipCardCents:     { ...cents(), default: 0 },
        expenseCents:     { ...cents(), default: 0 },
        withdrawalCents:  { ...cents(), default: 0 },
        incomeCents:      { ...cents(), default: 0 },
        tipPayoutCents:   { ...cents(), default: 0 },
        payments:         { type: Number, min: 0, default: 0 },
    },
    { _id: false }
)

const CashSessionSchema = new mongoose.Schema(
    {
        tenantId:   { type: oid, ref: "Tenant", required: true, immutable: true },
        branchId:   { type: oid, ref: "Branch", required: true, immutable: true },
        deviceId:   { type: oid, ref: "Device", required: true, immutable: true },
        deviceName: { type: String, maxlength: 60, default: "" },
        currency:   { type: String, enum: ["EUR", "CHF", "ARS"], required: true, immutable: true },
        status:     { type: String, enum: ["open", "closed"], default: "open" },
        // Recibe el efectivo que cobran los camareros desde sus equipos (la primera caja abierta del local)
        receivesFloor: { type: Boolean, default: false },

        // Apertura
        openedAt:            { type: Date, required: true, immutable: true },
        openedBy:            { type: ActorSchema, required: true, immutable: true },
        openingMode:         { type: String, enum: ["counted", "fixed"], required: true, immutable: true },
        openingCents:        { ...cents(), required: true, immutable: true },
        expectedOpeningCents:{ ...cents(), default: null },  // lo que dejó el turno anterior, o el monto fijo
        openingDiffCents:    { type: Number, default: 0, validate: Number.isInteger },
        openingDenoms:       { type: [DenomSchema], default: [] },

        // Cierre (ciego)
        closedAt:      { type: Date, default: null },
        closedBy:      { type: ActorSchema, default: null },
        countedCents:  { ...cents(), default: null },
        closingDenoms: { type: [DenomSchema], default: [] },
        expectedCents: { type: Number, default: null, validate: { validator: (v) => v === null || Number.isInteger(v), message: "Entero" } },
        diffCents:     { type: Number, default: null, validate: { validator: (v) => v === null || Number.isInteger(v), message: "Entero" } },
        takeOutCents:  { ...cents(), default: 0 },   // lo que se saca al cerrar (a la caja fuerte o al banco)
        leftCents:     { ...cents(), default: null }, // lo que queda en el cajón para el próximo turno
        totals:        { type: TotalsSchema, default: null },
        closeNote:     { type: String, trim: true, maxlength: 400, default: "" },
        noteBy:        { type: ActorSchema, default: null },
        diffAlerted:   { type: Boolean, default: false },
        staleAlerted:  { type: Boolean, default: false },
    },
    { timestamps: true, versionKey: false }
)
CashSessionSchema.index({ tenantId: 1, deviceId: 1 }, { unique: true, partialFilterExpression: { status: "open" }, name: "una_caja_abierta_por_equipo" })
CashSessionSchema.index({ tenantId: 1, branchId: 1, openedAt: -1 })
CashSessionSchema.index({ tenantId: 1, branchId: 1, closedAt: -1 })

const CashMovementSchema = new mongoose.Schema(
    {
        tenantId:   { type: oid, ref: "Tenant", required: true, immutable: true },
        branchId:   { type: oid, ref: "Branch", required: true, immutable: true },
        sessionId:  { type: oid, ref: "CashSession", required: true, immutable: true },
        type:       { type: String, enum: MOVEMENT_TYPES, required: true, immutable: true },
        amountCents:{ ...cents(1), required: true, immutable: true },
        category:   { type: String, enum: [...EXPENSE_CATEGORIES, null], default: null, immutable: true },
        supplier:   { type: String, trim: true, maxlength: 80, default: "", immutable: true },
        note:       { type: String, trim: true, maxlength: 200, default: "", immutable: true },
        by:         { type: ActorSchema, required: true, immutable: true },
        secondBy:   { type: ActorSchema, default: null, immutable: true }, // segunda firma (retiros grandes)
        at:         { type: Date, required: true, immutable: true },
        voidedAt:   { type: Date, default: null },
        voidedBy:   { type: ActorSchema, default: null },
        voidReason: { type: String, trim: true, maxlength: 200, default: null },
    },
    { timestamps: true, versionKey: false }
)
CashMovementSchema.index({ tenantId: 1, sessionId: 1 })
CashMovementSchema.index({ tenantId: 1, branchId: 1, at: -1 })

const BalanceUnlockSchema = new mongoose.Schema(
    {
        tenantId:   { type: oid, ref: "Tenant", required: true },
        branchId:   { type: oid, ref: "Branch", required: true },
        deviceId:   { type: oid, ref: "Device", required: true },
        employeeId: { type: oid, ref: "Employee", required: true },
        tokenHash:  { type: String, required: true, unique: true },
        expiresAt:  { type: Date, required: true },
    },
    { timestamps: true, versionKey: false }
)
BalanceUnlockSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 })

module.exports = {
    CashSession: mongoose.model("CashSession", CashSessionSchema),
    CashMovement: mongoose.model("CashMovement", CashMovementSchema),
    BalanceUnlock: mongoose.model("BalanceUnlock", BalanceUnlockSchema),
    MOVEMENT_TYPES, EXPENSE_CATEGORIES, MAX_CENTS,
}