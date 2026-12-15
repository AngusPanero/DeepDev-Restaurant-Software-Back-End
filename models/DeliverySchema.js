const mongoose = require("mongoose")

// ─────────────────────────────────────────────────────────────────────────────
// Reparto de los pedidos online con envío (módulo "delivery").
//
//   Delivery         → un envío por pedido online aceptado (se crea al aceptar).
//                      Estado del reparto, repartidor, PIN de entrega (cifrado),
//                      foto de la entrega (privada, se borra a los 15 días),
//                      incidencias e historial.
//   DriverState      → estado del repartidor en su turno (disponible / pausa /
//                      fuera) y su última posición (solo mientras reparte).
//   DeliverySettings → lo que decide el dueño: máximo de pedidos por repartidor,
//                      extras activados, teléfono del local para los clientes.
//
// Flujo:  waiting (esperando repartidor) → assigned (el encargado se lo asigna)
//         → accepted (el repartidor lo acepta en el local con su clave)
//         → on_route (retirado del local) → delivered (con el PIN del cliente)
//         on_route → absent (no había nadie) → el encargado: waiting (nuevo
//         intento) | pickup (el cliente lo retira en el local con el mismo PIN)
//         | failed (se cierra sin entregar).  pickup → delivered (caja, con PIN).
// ─────────────────────────────────────────────────────────────────────────────
// returned: el repartidor no encontró al cliente y dejó el pedido en el local (decide la caja)
const STATUSES = ["waiting", "assigned", "accepted", "on_route", "absent", "returned", "pickup", "delivered", "failed", "cancelled"]
const ACTIVE = ["waiting", "assigned", "accepted", "on_route", "absent", "returned", "pickup"]
const PLACES = ["hand", "reception", "door", "other", "local"] // dónde se entregó
const INCIDENTS = ["no_responde", "direccion", "danado", "otro", "emergencia"]
const PHOTO_DAYS = 15
const PIN_MAX_ATTEMPTS = 5

const PhotoSchema = new mongoose.Schema({
    publicId:  { type: String, maxlength: 200, required: true },
    version:   { type: Number, min: 0 },
    format:    { type: String, enum: ["jpg", "png", "webp"] },
    at:        { type: Date, default: Date.now },
    expiresAt: { type: Date, required: true }, // a los 15 días se borra de Cloudinary
    deletedAt: { type: Date, default: null },
}, { _id: false })

const PointSchema = new mongoose.Schema({
    lat: { type: Number, min: -90, max: 90 }, lng: { type: Number, min: -180, max: 180 },
    accuracyM: { type: Number, min: 0, max: 100_000 }, at: { type: Date, default: Date.now },
}, { _id: false })

const PersonSchema = new mongoose.Schema({
    id: { type: mongoose.Schema.Types.ObjectId, default: null }, name: { type: String, maxlength: 80, default: "" },
}, { _id: false })

const DeliverySchema = new mongoose.Schema(
    {
        tenantId: { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, immutable: true },
        branchId: { type: mongoose.Schema.Types.ObjectId, ref: "Branch", required: true, immutable: true },
        orderId:  { type: mongoose.Schema.Types.ObjectId, ref: "OnlineOrder", required: true, immutable: true },
        code:     { type: String, maxlength: 12, required: true },
        status:   { type: String, enum: STATUSES, default: "waiting", index: true },

        driver:   { type: PersonSchema, default: null },
        assignedBy: { type: PersonSchema, default: null },
        sequence: { type: Number, default: 0 }, // orden en la ruta del repartidor ("dejar para el final")
        attempt:  { type: Number, default: 1, min: 1, max: 10 },

        // PIN de entrega: AES-256-GCM (solo el servidor lo descifra para mostrárselo al cliente)
        pin: {
            enc:      { type: String, required: true, select: false },
            attempts: { type: Number, default: 0, min: 0 },
            locked:   { type: Boolean, default: false },
        },

        times: {
            assignedAt: Date, acceptedAt: Date, pickedUpAt: Date, nearAt: Date, absentAt: Date, deliveredAt: Date, deferredAt: Date,
        },
        checklistOk: { type: Boolean, default: false },

        outcome: {
            place:        { type: String, enum: PLACES, default: null },
            receiverName: { type: String, maxlength: 80, default: "" },
            note:         { type: String, maxlength: 200, default: "" },
            by:           { type: PersonSchema, default: null },
            authorizedBy: { type: PersonSchema, default: null }, // entrega sin PIN autorizada por el encargado
            at:           { type: Date, default: null },
            point:        { type: PointSchema, default: null },
        },
        photo: { type: PhotoSchema, default: null },          // foto de la entrega
        absent: {                                              // "no había nadie"
            at:    { type: Date, default: null },
            note:  { type: String, maxlength: 200, default: "" },
            point: { type: PointSchema, default: null },
            photo: { type: PhotoSchema, default: null },
        },
        // Cada visita sin nadie (puede haber varias: el repartidor vuelve a intentar)
        visits: {
            type: [new mongoose.Schema({
                at: { type: Date, default: Date.now }, note: { type: String, maxlength: 200, default: "" },
                point: { type: PointSchema, default: null }, photo: { type: PhotoSchema, default: null },
            }, { _id: true })],
            default: [], validate: { validator: (v) => v.length <= 10, message: "Máximo 10 visitas" },
        },
        // Fotos de respaldo que suma el repartidor en cualquier momento del reparto
        evidence: {
            type: [new mongoose.Schema({
                at: { type: Date, default: Date.now }, note: { type: String, maxlength: 200, default: "" },
                point: { type: PointSchema, default: null }, photo: { type: PhotoSchema, required: true },
            }, { _id: true })],
            default: [], validate: { validator: (v) => v.length <= 20, message: "Máximo 20 fotos" },
        },
        // Lo dejó en el local (se desliga del pedido; firma con su clave)
        returned: {
            at: { type: Date, default: null }, by: { type: PersonSchema, default: null },
            note: { type: String, maxlength: 200, default: "" }, point: { type: PointSchema, default: null },
        },
        incidents: {
            type: [new mongoose.Schema({
                kind: { type: String, enum: INCIDENTS, required: true }, note: { type: String, maxlength: 200, default: "" },
                at: { type: Date, default: Date.now }, point: { type: PointSchema, default: null }, photo: { type: PhotoSchema, default: null },
                seen: { type: Boolean, default: false },
            }, { _id: true })],
            default: [],
            validate: { validator: (v) => v.length <= 20, message: "Máximo 20 incidencias" },
        },

        // Posición del repartidor SOLO mientras lleva este pedido (se borra al terminar)
        driverPoint: { type: PointSchema, default: null },
        phoneViews:  { type: [new mongoose.Schema({ at: Date, by: String }, { _id: false })], default: [], validate: { validator: (v) => v.length <= 50 } },
        events: {
            type: [new mongoose.Schema({ type: String, at: { type: Date, default: Date.now }, note: { type: String, maxlength: 200 } }, { _id: false })],
            default: [],
        },
    },
    { timestamps: true }
)
DeliverySchema.index({ orderId: 1 }, { unique: true })
DeliverySchema.index({ tenantId: 1, branchId: 1, status: 1 })
DeliverySchema.index({ tenantId: 1, "driver.id": 1, status: 1 })
DeliverySchema.index({ "photo.expiresAt": 1 }, { partialFilterExpression: { "photo.deletedAt": null } })

const DriverStateSchema = new mongoose.Schema(
    {
        tenantId:   { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, immutable: true },
        branchId:   { type: mongoose.Schema.Types.ObjectId, ref: "Branch", required: true },
        employeeId: { type: mongoose.Schema.Types.ObjectId, ref: "Employee", required: true, immutable: true },
        name:       { type: String, maxlength: 80, default: "" },
        status:     { type: String, enum: ["available", "paused", "off"], default: "off" },
        since:      { type: Date, default: Date.now },
        lastSeenAt: { type: Date, default: null },
        point:      { type: PointSchema, default: null }, // solo con un reparto en curso
        emergency:  { at: { type: Date, default: null }, point: { type: PointSchema, default: null }, seen: { type: Boolean, default: true } },
    },
    { timestamps: true }
)
DriverStateSchema.index({ tenantId: 1, employeeId: 1 }, { unique: true })
DriverStateSchema.index({ tenantId: 1, branchId: 1, status: 1 })

const DeliverySettingsSchema = new mongoose.Schema(
    {
        tenantId: { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, unique: true, immutable: true },
        maxActive: { type: Number, min: 1, max: 12, default: 5 },       // pedidos a la vez por repartidor (lo elige el dueño)
        acceptRadiusM: { type: Number, min: 0, max: 2000, default: 300 }, // aceptar estando en el local (0 = no se controla)
        features: {
            checklist:  { type: Boolean, default: false }, // checklist de bultos antes de salir
            route:      { type: Boolean, default: true },  // ordenar por cercanía
            nearNotice: { type: Boolean, default: false }, // aviso al cliente "está llegando"
            emergency:  { type: Boolean, default: false }, // botón de emergencia
            tracking:   { type: Boolean, default: true },  // el cliente ve a cuánto está el repartidor
            liveMap:    { type: Boolean, default: false }, // el cliente ve al repartidor en un mapa (solo cuando su pedido es la próxima entrega)
        },
        // Teléfono de cada local para los clientes (pedido no entregado, retiro)
        phones: {
            type: [new mongoose.Schema({ branchId: { type: mongoose.Schema.Types.ObjectId, required: true }, phone: { type: String, maxlength: 30, default: "" } }, { _id: false })],
            default: [], validate: { validator: (v) => v.length <= 40 },
        },
        updatedAt: { type: Date, default: Date.now },
    },
    { timestamps: false }
)

const Delivery = mongoose.model("Delivery", DeliverySchema)
const DriverState = mongoose.model("DriverState", DriverStateSchema)
const DeliverySettings = mongoose.model("DeliverySettings", DeliverySettingsSchema)
module.exports = { Delivery, DriverState, DeliverySettings, STATUSES, ACTIVE, PLACES, INCIDENTS, PHOTO_DAYS, PIN_MAX_ATTEMPTS }