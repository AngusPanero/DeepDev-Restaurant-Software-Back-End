const mongoose = require("mongoose");

// ─────────────────────────────────────────────────────────────────────────────
// Plano de un local: plantas con mesas, paredes y rótulos ("Barra", "Entrada").
// Todo en unidades de grilla (enteros). El tamaño de cada mesa NO se guarda ni
// se acepta del front: sale de su forma (TABLE_SHAPES), así nadie dibuja una
// mesa gigante o fuera del plano. Uno por local; se reemplaza entero con
// control de versión (si dos personas editan, la segunda recibe 409).
// ─────────────────────────────────────────────────────────────────────────────
// w × h en celdas sin rotar y comensales por defecto (1 bloque = 4, 2 = 6, 3 = 8)
const TABLE_SHAPES = {
    square: { w: 2, h: 2, seats: 4, maxSeats: 4 },
    rect2:  { w: 4, h: 2, seats: 6, maxSeats: 6 },
    rect3:  { w: 6, h: 2, seats: 8, maxSeats: 8 },
    round:  { w: 2, h: 2, seats: 4, maxSeats: 6 },
    single: { w: 1, h: 1, seats: 1, maxSeats: 2 },
    bar:    { w: 1, h: 1, seats: 1, maxSeats: 1 }, // taburete de barra
};
const LIMITS = { floors: 5, tables: 150, walls: 200, labels: 60, minW: 10, maxW: 60, minH: 8, maxH: 40 };
const KEY = /^[a-z0-9-]{1,24}$/;

const TableSchema = new mongoose.Schema(
    {
        key:   { type: String, required: true, match: KEY },
        label: { type: String, required: true, trim: true, minlength: 1, maxlength: 12 },
        shape: { type: String, enum: Object.keys(TABLE_SHAPES), required: true },
        x:     { type: Number, required: true, min: 0, max: LIMITS.maxW },
        y:     { type: Number, required: true, min: 0, max: LIMITS.maxH },
        rot:   { type: Number, enum: [0, 90], default: 0 },
        seats: { type: Number, required: true, min: 1, max: 8 },
    },
    { _id: false }
);
const WallSchema = new mongoose.Schema(
    {
        x1: { type: Number, required: true, min: 0, max: LIMITS.maxW }, y1: { type: Number, required: true, min: 0, max: LIMITS.maxH },
        x2: { type: Number, required: true, min: 0, max: LIMITS.maxW }, y2: { type: Number, required: true, min: 0, max: LIMITS.maxH },
    },
    { _id: false }
);
const LabelSchema = new mongoose.Schema(
    {
        x:    { type: Number, required: true, min: 0, max: LIMITS.maxW },
        y:    { type: Number, required: true, min: 0, max: LIMITS.maxH },
        text: { type: String, required: true, trim: true, minlength: 1, maxlength: 30 },
    },
    { _id: false }
);
const FloorSchema = new mongoose.Schema(
    {
        key:    { type: String, required: true, match: KEY },
        name:   { type: String, required: true, trim: true, minlength: 1, maxlength: 40 },
        width:  { type: Number, required: true, min: LIMITS.minW, max: LIMITS.maxW },
        height: { type: Number, required: true, min: LIMITS.minH, max: LIMITS.maxH },
        tables: { type: [TableSchema], default: [] },
        walls:  { type: [WallSchema], default: [] },
        labels: { type: [LabelSchema], default: [] },
    },
    { _id: false }
);

const FloorPlanSchema = new mongoose.Schema(
    {
        tenantId:  { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, index: true, immutable: true },
        branchId:  { type: mongoose.Schema.Types.ObjectId, ref: "Branch", required: true, immutable: true },
        floors:    { type: [FloorSchema], default: [] },
        version:   { type: Number, default: 0, min: 0 },
        updatedBy: { type: String, default: null },
        // Candado de reservas del local: alta o edición de reservas de a una por vez,
        // así la regla de los 30 min entre reservas de la misma mesa no se rompe con
        // dos encargados guardando a la vez. Vence solo (por si el proceso se corta).
        resLockUntil: { type: Date, default: null },
        resLockId:    { type: String, default: null },
    },
    { timestamps: true, versionKey: false }
);
FloorPlanSchema.index({ branchId: 1 }, { unique: true });

// Tamaño real de una mesa según forma y rotación
const tableSize = (t) => {
    const s = TABLE_SHAPES[t.shape];
    return t.rot === 90 ? { w: s.h, h: s.w } : { w: s.w, h: s.h };
};

module.exports = mongoose.model("FloorPlan", FloorPlanSchema);
module.exports.TABLE_SHAPES = TABLE_SHAPES;
module.exports.LIMITS = LIMITS;
module.exports.tableSize = tableSize;