// ─────────────────────────────────────────────────────────────────────────────
// Ayudas de validación compartidas por los routers (zod).
// ─────────────────────────────────────────────────────────────────────────────
const { z } = require("zod")

const OBJECT_ID = /^[a-f0-9]{24}$/i

// Texto de una línea: recortado, con largo mínimo y máximo, sin caracteres de
// control (sirven para romper tickets ESC/POS, logs y HTML)
const line = (min, max) =>
    z.string().trim().min(min).max(max).refine((v) => !/[\u0000-\u001F\u007F]/.test(v), "Caracteres inválidos")

const objectId = z.string().regex(OBJECT_ID, "ID inválido")

// 400 con los campos que fallaron (sin valores: pueden traer claves)
const badRequest = (res, error) =>
    res.status(400).json({
        code: "VALIDATION_ERROR",
        fields: error.issues.slice(0, 10).map((i) => ({ path: i.path.join("."), message: i.message })),
    })

module.exports = { OBJECT_ID, line, objectId, badRequest }