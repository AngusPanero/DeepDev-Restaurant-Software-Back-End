const Printer = require("../models/PrinterSchema")
const Branch = require("../models/BranchSchema")

// ─────────────────────────────────────────────────────────────────────────────
// A qué comandera va cada parte de una comanda.
//
// Cada línea pertenece a una estación (cocina o barra). Para la planta de la
// mesa se busca, en este orden:
//   1. Lo que eligió el camarero para esta comanda (si es una impresora activa del local).
//   2. La regla fija del dueño para esa planta y estación (printRouting.routes).
//   3. Impresoras de esa estación: primero las de esa planta, después las de todas
//      las plantas. Si hay varias en el mismo nivel, la marcada como principal;
//      si no hay una sola principal, la más antigua y se avisa (ambiguous).
//   4. Lo mismo con las impresoras "general" (atienden cocina y barra).
//   5. La impresora por defecto del local.
//   6. Cualquier impresora activa del local (con el nombre de la estación arriba).
// Las de caja (recibos) nunca reciben comandas.
//
// Con una sola impresora para todo salen DOS tickets en la misma: uno por
// estación, cada uno con su título. Por eso el resultado es una lista por
// estación, no por impresora.
//
// El front tiene la misma lógica (src/local/printRouting.ts) solo para mostrar
// "Se imprime en…" antes de enviar; lo que vale es lo que decide el servidor.
// ─────────────────────────────────────────────────────────────────────────────
const COMANDA_STATIONS = ["cocina", "barra"]
const MAX_ROUTES = 20

const sid = (v) => (v == null ? "" : String(v))
const stationOf = (l) => (l.station === "barra" ? "barra" : "cocina")

// Lo que hace falta para rutear un local: impresoras activas (sin las de caja) y sus reglas
async function loadPrintCtx(tenantId, branchId) {
    const [printers, branch] = await Promise.all([
        Printer.find({ tenantId, branchId, status: "active", station: { $ne: "caja" } })
            .select("name station floorKeys primary createdAt").sort({ createdAt: 1 }).limit(20).lean(),
        Branch.findOne({ _id: branchId, tenantId }).select("printRouting").lean(),
    ])
    return {
        printers: printers.map((p) => ({ id: sid(p._id), name: p.name, station: p.station, floorKeys: p.floorKeys || [], primary: !!p.primary })),
        routes: (branch?.printRouting?.routes || []).map((r) => ({ floorKey: r.floorKey, station: r.station, printerId: sid(r.printerId) })),
        defaultPrinterId: sid(branch?.printRouting?.defaultPrinterId) || null,
    }
}

// Impresora para una estación en una planta. Devuelve { printer, how, options? } o null.
function resolvePrinter(ctx, floorKey, station, overrideId) {
    const list = ctx.printers
    const byId = (id) => list.find((p) => p.id === id)
    if (overrideId && byId(overrideId)) return { printer: byId(overrideId), how: "manual" }

    const rule = ctx.routes.find((r) => r.floorKey === floorKey && r.station === station)
    if (rule && byId(rule.printerId)) return { printer: byId(rule.printerId), how: "regla" }

    const onFloor = (p) => !!floorKey && p.floorKeys.includes(floorKey)
    const allFloors = (p) => p.floorKeys.length === 0
    const tiers = [
        list.filter((p) => p.station === station && onFloor(p)),
        list.filter((p) => p.station === station && allFloors(p)),
        list.filter((p) => p.station === "general" && onFloor(p)),
        list.filter((p) => p.station === "general" && allFloors(p)),
    ]
    for (const tier of tiers) {
        if (!tier.length) continue
        if (tier.length === 1) return { printer: tier[0], how: "auto" }
        const primaries = tier.filter((p) => p.primary)
        if (primaries.length === 1) return { printer: primaries[0], how: "auto" }
        // Dos o más del mismo tipo en la misma planta sin una principal: se elige la más antigua y se avisa
        return { printer: tier[0], how: "auto", options: tier.map((p) => ({ id: p.id, name: p.name })) }
    }
    if (ctx.defaultPrinterId && byId(ctx.defaultPrinterId)) return { printer: byId(ctx.defaultPrinterId), how: "defecto" }
    if (list.length) return { printer: list[0], how: "defecto" }
    return null
}

// Destino por estación de las líneas de una comanda.
// overrides: [{ station, printerId }] elegidos por el camarero para esta comanda.
function printTargetsFor(lines, floorKey, ctx, overrides = []) {
    const stations = [...new Set(lines.filter((l) => l.kind !== "set").map(stationOf))]
    return COMANDA_STATIONS.filter((s) => stations.includes(s)).map((station) => {
        const override = overrides.find((o) => o.station === station)?.printerId
        const r = resolvePrinter(ctx, floorKey, station, override)
        return r
            ? { station, printerId: r.printer.id, printerName: r.printer.name, how: r.how, ...(r.options ? { options: r.options } : {}) }
            : { station, printerId: null, printerName: null, how: "sin_impresora" }
    })
}

module.exports = { loadPrintCtx, resolvePrinter, printTargetsFor, stationOf, COMANDA_STATIONS, MAX_ROUTES }