const express = require("express")
const mongoose = require("mongoose")
const { z } = require("zod")
const { deviceAuth, requireStaff, deviceLimiter, checkEmployeePin } = require("./deviceRouter")
const { DeviceConflict, recordConflict, KEEP_RESOLVED_MS } = require("../models/DeviceOpSchema")

// ─────────────────────────────────────────────────────────────────────────────
// Modo sin internet: conflictos.
//
// Las operaciones hechas sin internet suben por las rutas de siempre (con los
// encabezados X-Offline-At / X-Offline-Seq, ver deviceAuth), así el servidor
// valida exactamente igual con o sin conexión. Lo que al subir no encaja queda
// como conflicto:
//   - el servidor registra solo lo que detecta él (pedido doble, anulación sin
//     clave, mesa abierta en dos equipos, saltos de numeración, recibo ya impreso);
//   - el equipo informa lo que no pudo subir (op_failed) y lo que alguien quitó
//     antes de subir (op_dropped). Solo esos dos tipos puede informar un equipo.
//
// Lo ven y lo cierran el encargado, la caja y el dueño (con su clave).
// ─────────────────────────────────────────────────────────────────────────────
const syncRouter = express.Router()

const SALA_ROLES = ["camarero", "caja", "encargado", "admin"]
const REVIEW_ROLES = ["caja", "encargado", "admin"]
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const OBJECT_ID = /^[a-f0-9]{24}$/i
const TABLE_KEY = /^[a-z0-9-]{1,24}$/

const needsSala = (req, res, next) =>
    (req.restaurant.modules || []).includes("sala") ? next() : res.status(403).json({ code: "MODULE_REQUIRED", module: "sala" })
const guards = [deviceLimiter, deviceAuth, requireStaff(SALA_ROLES), needsSala]
const reviewGuards = [deviceLimiter, deviceAuth, requireStaff(REVIEW_ROLES), needsSala]
const bad = (res) => res.status(400).json({ code: "VALIDATION_ERROR" })
const fail = (res, label, error) => {
    console.error(`${label} 🔴`, error?.message)
    return res.status(500).json({ code: "INTERNAL_ERROR" })
}
const who = (req) => ({ id: req.staff.id, name: req.staff.name })
// Texto libre: sin caracteres de control, recortado
const cleanText = (max) => z.string().max(max * 2)
    .transform((v) => v.replace(/[\u0000-\u001F\u007F-\u009F]/g, " ").replace(/\s+/g, " ").trim().slice(0, max))

const conflictOut = (c) => ({
    id: String(c._id), kind: c.kind, tableKey: c.tableKey, tableLabel: c.tableLabel, summary: c.summary, code: c.code,
    lines: (c.lines || []).map((l) => ({ name: l.name, qty: l.qty })),
    by: c.by?.name || "", deviceName: c.deviceName || "", at: c.at,
    status: c.status, resolvedBy: c.resolvedBy?.name || null, resolvedAt: c.resolvedAt, note: c.note || "",
})

// ─── El equipo informa algo que no pudo subir o que alguien quitó ────────────
const reportSchema = z.strictObject({
    clientOpId: z.string().regex(UUID),
    kind: z.enum(["op_failed", "op_dropped"]),
    code: z.string().regex(/^[A-Z_]{2,40}$/).optional(),
    tableKey: z.string().regex(TABLE_KEY).optional(),
    tableLabel: cleanText(40).optional(),
    summary: cleanText(300).refine((v) => v.length >= 3),
    lines: z.array(z.strictObject({ name: cleanText(120), qty: z.number().int().min(0).max(999) })).max(30).default([]),
})
syncRouter.post("/device/conflicts", ...guards, async (req, res) => {
    const parsed = reportSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const d = parsed.data
        const c = await recordConflict(req, {
            kind: d.kind, clientOpId: d.clientOpId, code: d.code ?? null, tableKey: d.tableKey ?? null, tableLabel: d.tableLabel ?? null,
            summary: d.summary, lines: d.lines, by: who(req),
        })
        return res.status(c ? 201 : 200).json({ ok: true })
    } catch (error) {
        return fail(res, "Device report conflict", error)
    }
})

// ─── Encargado / caja: lista y cantidad de abiertos ──────────────────────────
// ?count=1 → solo la cantidad (para el número que titila, se consulta seguido)
syncRouter.get("/device/conflicts", ...reviewGuards, async (req, res) => {
    try {
        const scope = { tenantId: req.device.tenantId, branchId: req.device.branchId }
        const open = await DeviceConflict.countDocuments({ ...scope, status: "open" })
        if (req.query.count === "1") return res.status(200).json({ open })
        const [items, recent] = await Promise.all([
            DeviceConflict.find({ ...scope, status: "open" }).sort({ at: -1 }).limit(200).lean(),
            DeviceConflict.find({ ...scope, status: "resolved", resolvedAt: { $gte: new Date(Date.now() - 24 * 60 * 60 * 1000) } }).sort({ resolvedAt: -1 }).limit(30).lean(),
        ])
        return res.status(200).json({ open, items: items.map(conflictOut), recent: recent.map(conflictOut) })
    } catch (error) {
        return fail(res, "Device list conflicts", error)
    }
})

// ─── Marcar como revisado (con la clave de quien está en el equipo) ──────────
const resolveSchema = z.strictObject({
    pin: z.string().regex(/^\d{4,6}$/),
    note: cleanText(200).optional(),
})
syncRouter.post("/device/conflicts/:conflictId/resolve", ...reviewGuards, async (req, res) => {
    if (!OBJECT_ID.test(req.params.conflictId)) return res.status(404).json({ code: "NOT_FOUND" })
    const parsed = resolveSchema.safeParse(req.body)
    if (!parsed.success) return bad(res)
    try {
        const check = await checkEmployeePin(req.staff.id, req.device.tenantId, parsed.data.pin)
        if (!check.ok) return res.status(check.status).json(check.body)
        const now = new Date()
        const c = await DeviceConflict.findOneAndUpdate(
            { _id: new mongoose.Types.ObjectId(req.params.conflictId), tenantId: req.device.tenantId, branchId: req.device.branchId, status: "open" },
            { $set: { status: "resolved", resolvedBy: who(req), resolvedAt: now, note: parsed.data.note ?? "", expireAt: new Date(now.getTime() + KEEP_RESOLVED_MS) } },
            { returnDocument: "after" }
        ).lean()
        if (!c) return res.status(404).json({ code: "NOT_FOUND" })
        console.info(`Conflicto revisado · ${c.kind} · por ${req.staff.name}`)
        return res.status(200).json({ conflict: conflictOut(c) })
    } catch (error) {
        return fail(res, "Device resolve conflict", error)
    }
})

module.exports = syncRouter