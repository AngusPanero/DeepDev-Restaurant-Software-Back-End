// ─────────────────────────────────────────────────────────────────────────────
// Carga comandas de prueba: abre las mesas 1 a 15 de un local y manda una
// comanda a cada una, con platos y bebidas de la carta (con sus opciones
// obligatorias). Sirve para probar la caja, la cocina y la barra con trabajo.
// Las comandas quedan escalonadas en el tiempo (la mesa 1 es la más vieja), así
// en cocina se ven en orden de llegada y con distintos minutos de espera.
//
// Uso (desde la carpeta del back, donde está index.js):
//   node scripts/seedOrders.js --dry-run                 → muestra qué haría, sin tocar la base
//   node scripts/seedOrders.js --confirm                 → carga en el primer local activo
//   node scripts/seedOrders.js --confirm --branch=Centro → elige el local por nombre
//   node scripts/seedOrders.js --confirm --minutes=30    → la más vieja hace 30 min (por defecto 15)
//
// Seguridad:
//   - Sin --confirm no escribe nada. Con NODE_ENV=production se niega salvo que
//     además pases --production (no se cargan comandas falsas en un local real).
//   - Las mesas que ya están abiertas no se tocan (se saltean).
//   - Pasa por los modelos de Mongoose (mismas validaciones) y calcula los
//     precios igual que el servidor: precio de la carta + extras elegidos.
// ─────────────────────────────────────────────────────────────────────────────
require("dotenv").config()
const crypto = require("crypto")
const mongoose = require("mongoose")
const Tenant = require("../models/TenantSchema")
const Branch = require("../models/BranchSchema")
const FloorPlan = require("../models/FloorPlanSchema")
const Employee = require("../models/EmployeeSchema")
const { MenuCategory, MenuItem, LANGUAGES } = require("../models/MenuItemSchema")
const TableSession = require("../models/TableSessionSchema")
const Order = require("../models/OrderSchema")

const argv = process.argv.slice(2)
const args = new Set(argv)
const DRY = args.has("--dry-run")
const value = (name) => argv.find((a) => a.startsWith(`--${name}=`))?.slice(name.length + 3)
const BRANCH = value("branch")
const MINUTES = Math.min(180, Math.max(1, Number(value("minutes")) || 15))
const TABLES = Array.from({ length: 15 }, (_, i) => String(i + 1))

// Azar reproducible por mesa (mismas comandas si se corre de nuevo sobre otra base)
const rng = (seed) => () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648 }
const pick = (r, list) => list[Math.floor(r() * list.length)]
const firstName = (names, langs) => [...langs, ...LANGUAGES].map((l) => names?.[l]).find(Boolean) || "—"

// Una línea con precio calculado como en el servidor (precio + extras de las opciones elegidas)
function line(item, r, langs) {
    const options = []
    let unit = item.priceCents
    for (const g of item.modifierGroups || []) {
        const n = g.min > 0 ? g.min : (r() < 0.3 ? 1 : 0) // obligatorias siempre; opcionales a veces
        const chosen = [...g.options].sort(() => r() - 0.5).slice(0, Math.min(n, g.max, g.options.length))
        for (const o of chosen) {
            unit += o.priceDeltaCents || 0
            options.push({ groupKey: g.key, optionKey: o.key, name: firstName(o.names, langs), deltaCents: o.priceDeltaCents || 0 })
        }
    }
    unit = Math.max(0, unit)
    const qty = r() < 0.7 ? 1 : r() < 0.7 ? 2 : 3
    return {
        itemId: item._id, name: firstName(item.names, langs), qty, unitCents: unit, options,
        note: r() < 0.15 ? pick(r, ["sin sal", "sin cebolla", "para compartir", "poco picante"]) : "",
        course: item.course, station: item.station || "cocina", kind: "item", held: false,
    }
}

async function main() {
    if (!DRY && !args.has("--confirm")) {
        console.log("Agregá --confirm para cargar las comandas (o --dry-run para ver qué haría).")
        process.exitCode = 1
        return
    }
    if (!DRY && process.env.NODE_ENV === "production" && !args.has("--production")) {
        console.error("NODE_ENV=production: no se cargan comandas de prueba salvo con --production 🔴")
        process.exitCode = 1
        return
    }
    if (!process.env.MONGO_URI) throw new Error("Falta MONGO_URI")

    await mongoose.connect(process.env.MONGO_URI, { serverSelectionTimeoutMS: 10000 })
    try {
        const tenant = await Tenant.findOne().select("_id name").lean()
        if (!tenant) throw new Error("No hay restaurante creado: crealo primero desde /superadmin")
        const branch = await Branch.findOne({ tenantId: tenant._id, status: "active", ...(BRANCH ? { name: BRANCH } : {}) }).select("_id name languages").lean()
        if (!branch) throw new Error(BRANCH ? `No hay un local activo llamado "${BRANCH}"` : "No hay locales activos")
        const langs = branch.languages || []

        // Mesas 1 a 15 del plano (por su número)
        const plan = await FloorPlan.findOne({ tenantId: tenant._id, branchId: branch._id }).select("floors").lean()
        const byLabel = new Map()
        for (const f of plan?.floors || []) for (const t of f.tables || []) byLabel.set(String(t.label), { key: t.key, label: t.label, floorKey: f.key, seats: t.seats })
        const missing = TABLES.filter((l) => !byLabel.has(l))
        if (missing.length) console.log(`🟠 El plano no tiene las mesas ${missing.join(", ")}: se saltean (dibujalas en Admin → Plano)`)

        // Carta disponible en este local (activa, categoría activa, no agotada)
        const cats = new Set((await MenuCategory.find({ tenantId: tenant._id, active: true }).select("_id").lean()).map((c) => String(c._id)))
        const items = (await MenuItem.find({ tenantId: tenant._id, active: true, $or: [{ branchIds: { $size: 0 } }, { branchIds: branch._id }] }).lean())
            .filter((i) => cats.has(String(i.categoryId)) && !(i.soldOutIn || []).some((b) => String(b) === String(branch._id)))
        const food = items.filter((i) => (i.station || "cocina") === "cocina")
        const drinks = items.filter((i) => i.station === "barra")
        if (!food.length && !drinks.length) throw new Error("La carta está vacía: cargala primero (node scripts/seedMenu.js --confirm)")

        // Quién figura como que abrió y mandó (un camarero del local, si hay)
        const staff = await Employee.findOne({ tenantId: tenant._id, active: true, role: { $in: ["camarero", "encargado", "admin"] }, $or: [{ role: "admin" }, { branchIds: branch._id }] })
            .sort({ role: 1 }).select("_id name").lean()
        const who = staff ? { id: staff._id, name: staff.name } : { id: new mongoose.Types.ObjectId(), name: "Prueba" }

        const open = new Set((await TableSession.find({ tenantId: tenant._id, branchId: branch._id, status: "open" }).select("tableKey").lean()).map((s) => s.tableKey))
        const now = Date.now()
        const todo = TABLES.map((l) => byLabel.get(l)).filter(Boolean)
        let made = 0

        for (const [i, t] of todo.entries()) {
            if (open.has(t.key)) { console.log(`– Mesa ${t.label}: ya está abierta, no se toca`); continue }
            const r = rng(1000 + Number(t.label) * 7919)
            const lines = []
            const nFood = food.length ? 1 + Math.floor(r() * 3) : 0
            const used = new Set()
            for (let k = 0; k < nFood; k++) {
                const it = pick(r, food)
                if (used.has(String(it._id))) continue
                used.add(String(it._id))
                lines.push(line(it, r, langs))
            }
            if (drinks.length && r() < 0.85) lines.push(line(pick(r, drinks), r, langs))
            if (!lines.length) continue
            const total = lines.reduce((n, l) => n + l.unitCents * l.qty, 0)
            // Escalonadas: la mesa 1 es la más vieja (hace MINUTES minutos), la 15 la más nueva
            const at = new Date(now - Math.round(((todo.length - 1 - i) / Math.max(1, todo.length - 1)) * MINUTES * 60_000) - 30_000)
            const guests = Math.min(t.seats || 4, 1 + Math.floor(r() * (t.seats || 4)))

            console.log(`${DRY ? "·" : "✔"} Mesa ${t.label} (${guests} pers., hace ${Math.round((now - at) / 60000)} min): ${lines.map((l) => `${l.qty}× ${l.name}${l.options.length ? ` [${l.options.map((o) => o.name).join(", ")}]` : ""}`).join(" · ")} = ${(total / 100).toFixed(2)}`)
            if (DRY) { made++; continue }

            let session
            try {
                session = await TableSession.create({
                    tenantId: tenant._id, branchId: branch._id, tableKey: t.key, tableLabel: t.label, floorKey: t.floorKey,
                    guests, openedBy: who, openedAt: at, totalCents: total,
                })
            } catch (error) {
                if (error?.code === 11000) { console.log(`– Mesa ${t.label}: se abrió recién, se saltea`); continue }
                throw error
            }
            try {
                // timestamps: false para respetar la hora escalonada (si no, Mongoose pone "ahora")
                await new Order({
                    tenantId: tenant._id, branchId: branch._id, sessionId: session._id, tableKey: t.key,
                    clientOpId: crypto.randomUUID(), lines, totalCents: total, sentBy: who, createdAt: at, updatedAt: at,
                }).save({ timestamps: false })
            } catch (error) {
                await TableSession.deleteOne({ _id: session._id }) // sin comanda no queda la mesa abierta
                throw error
            }
            made++
        }
        console.log(`${DRY ? "Simulación" : "Listo"}: ${made} comandas en "${branch.name}" ${DRY ? "(no se escribió nada)" : "🟢"}`)
    } finally {
        await mongoose.disconnect()
    }
}

main().catch((err) => {
    console.error("seedOrders 🔴", err.message)
    process.exitCode = 1
})