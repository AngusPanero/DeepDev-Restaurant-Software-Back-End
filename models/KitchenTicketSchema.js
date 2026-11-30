const mongoose = require("mongoose");

// ─────────────────────────────────────────────────────────────────────────────
// Estado de cada comanda en la pantalla de cocina / barra.
//
// Una "comanda de cocina" (ticket) es lo que se envió junto a esa estación:
// las líneas de una comanda que salieron al enviar, o las que se marcharon
// juntas después (clave = idDeComanda:momento en ms, 0 = al enviar). Los
// tickets se arman en el back desde las comandas; acá se guarda solo lo que
// decide la cocina: el orden manual (rank), si se unió a otro ticket de la
// misma mesa (mergedInto) y si ya se despachó (bumpedAt, para recuperarlo).
// Se borra solo un día después de despachado o de la última vez que se tocó.
// ─────────────────────────────────────────────────────────────────────────────
const KEY = /^[a-f0-9]{24}:\d{1,15}$/;
const STATIONS = ["cocina", "barra"];

const KitchenTicketSchema = new mongoose.Schema(
    {
        tenantId:   { type: mongoose.Schema.Types.ObjectId, ref: "Tenant", required: true, immutable: true },
        branchId:   { type: mongoose.Schema.Types.ObjectId, ref: "Branch", required: true, immutable: true },
        station:    { type: String, enum: STATIONS, required: true, immutable: true },
        key:        { type: String, required: true, match: KEY, immutable: true },
        rank:       { type: Number, default: null, min: 0, max: 1e15 },
        mergedInto: { type: String, default: null, match: KEY },
        bumpedAt:   { type: Date, default: null },
        bumpedBy:   { id: mongoose.Schema.Types.ObjectId, name: String },
        expireAt:   { type: Date, required: true },
    },
    { timestamps: true, versionKey: false }
);
KitchenTicketSchema.index({ branchId: 1, station: 1, key: 1 }, { unique: true, name: "un_estado_por_ticket" });
KitchenTicketSchema.index({ expireAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model("KitchenTicket", KitchenTicketSchema);
module.exports.KEY = KEY;
module.exports.STATIONS = STATIONS;