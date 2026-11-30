// ─────────────────────────────────────────────────────────────────────────────
// Guardas del panel del DUEÑO, compartidas por adminRouter y menuRouter.
//
//   ownerGuards = verifyToken → requireRole("admin") → loadOwner
//     - verifyToken: token verificado con checkRevoked; uid, rol y restaurante
//       salen SIEMPRE del token, nunca del body, query o params.
//     - requireRole("admin"): corta si el restaurante está desactivado.
//     - loadOwner: el token tiene que ser del dueño activo en la base.
//   ownerSign(sección) = clave de firma del dueño (signPin) con el intento
//     reservado antes de verificar: 5 fallos → 423 por 15 min.
// ─────────────────────────────────────────────────────────────────────────────
const Tenant = require("../models/TenantSchema")
const Employee = require("../models/EmployeeSchema")
const verifyToken = require("./authMiddleware")
const { audit } = require("./requireSignature")
const { verifyPinHash, EMPLOYEE_PIN_REGEX } = require("../utils/signPin")
const { OBJECT_ID } = require("../utils/validators")

const MAX_PIN_ATTEMPTS = 5
const PIN_LOCK_MS = 15 * 60 * 1000

// ─── Guardas ──────────────────────────────────────────────────────────────────
async function loadOwner(req, res, next) {
    try {
        const tenantId = req.tenant.tenantId
        const [owner, tenant] = await Promise.all([
            Employee.findOne({ tenantId, firebaseUid: req.user.uid, role: "admin", active: true })
                .select("_id name +signPinHash pinLockedUntil").lean(),
            Tenant.findOne({ _id: tenantId, status: "active" })
                .select("name country product modules maxBranches branchCount status").lean(),
        ])
        if (!owner || !tenant) return res.status(403).json({ code: "FORBIDDEN" })
        req.owner = { empId: owner._id, name: owner.name, hasPin: !!owner.signPinHash, pinLockedUntil: owner.pinLockedUntil }
        req.restaurant = tenant
        // Para la auditoría (requireSignature.audit lee freshAdmin)
        req.freshAdmin = { uid: req.user.uid, email: req.user.email || null }
        next()
    } catch (error) {
        console.error("loadOwner 🔴", error?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
}
const ownerGuards = [verifyToken, verifyToken.requireRole("admin"), loadOwner]

// Clave de firma del dueño. Reserva el intento ANTES de verificar (scrypt es
// caro y los pedidos pueden venir en paralelo): el sexto pedido simultáneo ya
// no llega a comparar. Devuelve null si está bien, o la respuesta de error.
async function checkOwnerPin(req, res, pin, section) {
    const empId = req.owner.empId
    const now = new Date()
    // Bloqueo vencido: se limpia
    await Employee.updateOne({ _id: empId, pinLockedUntil: { $ne: null, $lte: now } }, { $set: { pinFailedCount: 0, pinLockedUntil: null } })

    const slot = await Employee.findOneAndUpdate(
        { _id: empId, active: true, pinFailedCount: { $lt: MAX_PIN_ATTEMPTS }, $or: [{ pinLockedUntil: null }, { pinLockedUntil: { $lte: now } }] },
        { $inc: { pinFailedCount: 1 } },
        { returnDocument: "after" }
    ).select("+signPinHash pinFailedCount").lean()

    if (!slot) {
        const cur = await Employee.findById(empId).select("pinLockedUntil").lean()
        const left = cur?.pinLockedUntil ? Math.max(1, Math.ceil((new Date(cur.pinLockedUntil) - now) / 60000)) : 15
        await audit(req, section, "locked")
        return res.status(423).json({ code: "PIN_LOCKED", retryAfterMinutes: left })
    }
    if (!slot.signPinHash) {
        await Employee.updateOne({ _id: empId, pinFailedCount: { $gt: 0 } }, { $inc: { pinFailedCount: -1 } })
        return res.status(409).json({ code: "PIN_NOT_SET" })
    }

    const ok = await verifyPinHash(typeof pin === "string" ? pin : "", slot.signPinHash, EMPLOYEE_PIN_REGEX)
    if (ok) {
        await Employee.updateOne({ _id: empId }, { $set: { pinFailedCount: 0, pinLockedUntil: null } })
        return null
    }
    await audit(req, section, "bad_pin")
    if (slot.pinFailedCount >= MAX_PIN_ATTEMPTS) {
        await Employee.updateOne({ _id: empId }, { $set: { pinLockedUntil: new Date(Date.now() + PIN_LOCK_MS) } })
        return res.status(423).json({ code: "PIN_LOCKED", retryAfterMinutes: PIN_LOCK_MS / 60000 })
    }
    return res.status(401).json({ code: "PIN_INVALID", remaining: MAX_PIN_ATTEMPTS - slot.pinFailedCount })
}

// Middleware: lee req.body.pin, lo borra del body y lo verifica
const ownerSign = (section) => async (req, res, next) => {
    const pin = req.body?.pin
    if (req.body) delete req.body.pin
    try {
        const error = await checkOwnerPin(req, res, pin, section)
        if (error) return
        next()
    } catch (err) {
        console.error("ownerSign 🔴", err?.message)
        return res.status(500).json({ code: "INTERNAL_ERROR" })
    }
}

const validId = (param) => (req, res, next) =>
    OBJECT_ID.test(String(req.params[param] || "")) ? next() : res.status(404).json({ code: "NOT_FOUND" })

module.exports = { loadOwner, ownerGuards, checkOwnerPin, ownerSign, validId, MAX_PIN_ATTEMPTS, PIN_LOCK_MS }