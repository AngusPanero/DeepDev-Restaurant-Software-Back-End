// ─────────────────────────────────────────────────────────────────────────────
// Procesos programados del club de fidelización. Corren dentro del servidor
// cada 30 minutos (y una vez al minuto de arrancar).
//
// Con varias instancias de Render corre UNA sola a la vez: un candado en el
// documento del restaurante (atómico, vence solo a los 10 min por si una
// instancia se cae en el medio). Además cada cupón tiene su clave única
// (cumpleaños:cliente:año, te-extrañamos:cliente:día), así que aunque dos
// corridas se pisaran, nadie recibe dos cupones.
//
//   1. Vencer cupones y liberar/canjear cupones reservados que quedaron colgados
//   2. Cupones de cumpleaños (X días antes, en la zona del local)
//   3. "Te extrañamos" (sin visitas en X días, con descanso entre envíos; dura 7 días)
//   4. Vencimiento de puntos y sellos por inactividad (si el dueño lo configuró)
//
// Los mails salen en tandas chicas con pausa entre envíos (no saturar el SMTP).
// ─────────────────────────────────────────────────────────────────────────────
const crypto = require("crypto")
const Tenant = require("../models/TenantSchema")
const Customer = require("../models/CustomerSchema")
const Coupon = require("../models/CouponSchema")
const TableSession = require("../models/TableSessionSchema")
const Sale = require("../models/SaleSchema")
const loyalty = require("../routes/loyaltyRouter")

const { loadTenant, moduleOn, settingsOf, issueCoupon, mailCoupon, clubTimezone, dayIn, ledger, WINBACK_VALID_DAYS } = loyalty.internals
const EVERY_MS = 30 * 60 * 1000
const FIRST_RUN_MS = 60 * 1000
const LOCK_MS = 10 * 60 * 1000
const BATCH = 200
const MAIL_PAUSE_MS = 400
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const DAY = 86_400_000

async function withLock(tenantId, fn) {
    const id = crypto.randomUUID()
    const now = new Date()
    const got = await Tenant.updateOne(
        { _id: tenantId, $or: [{ "loyaltyJobLock.until": null }, { "loyaltyJobLock.until": { $lte: now } }, { loyaltyJobLock: null }] },
        { $set: { loyaltyJobLock: { until: new Date(now.getTime() + LOCK_MS), id } } }
    )
    if (!(got.modifiedCount ?? got.matchedCount)) return false
    try { await fn() } finally {
        await Tenant.updateOne({ _id: tenantId, "loyaltyJobLock.id": id }, { $set: { loyaltyJobLock: { until: null, id: null } } }).catch(() => {})
    }
    return true
}

// 1a) Cupones vencidos
async function expireCoupons() {
    const r = await Coupon.updateMany({ status: "active", expiresAt: { $ne: null, $lte: new Date() } }, { $set: { status: "expired" } })
    if (r.modifiedCount) console.info(`Club · ${r.modifiedCount} cupones vencidos`)
}

// 1b) Reservados colgados (el gancho del cierre falló o la mesa se canceló)
async function settleReserved(tenant) {
    const stale = await Coupon.find({ status: "reserved", "reserved.at": { $lte: new Date(Date.now() - 10 * 60 * 1000) } })
        .select("_id customerId reserved").limit(BATCH).lean()
    for (const c of stale) {
        const s = await TableSession.findById(c.reserved.sessionId).select("status discount saleId branchId").lean()
        const stillApplied = s && String(s.discount?.couponId || "") === String(c._id)
        if (s?.status === "open" && stillApplied) continue // mesa abierta con el cupón: está bien
        if (s?.status === "closed" && stillApplied) {
            const sale = s.saleId ? await Sale.findById(s.saleId).select("_id discountCents").lean() : null
            await Coupon.updateOne({ _id: c._id, status: "reserved" }, { $set: { status: "redeemed", redeemed: { sessionId: s._id, saleId: sale?._id ?? null, branchId: s.branchId, discountCents: sale?.discountCents ?? 0, at: new Date() } } })
            await ledger({ tenantId: tenant._id, customerId: c.customerId, kind: "coupon_redeemed", couponId: c._id, note: "conciliado", key: `redeemed:${c._id}` })
            continue
        }
        // Mesa cancelada, borrada o con el descuento quitado: vuelve a estar disponible
        await Coupon.updateOne({ _id: c._id, status: "reserved" }, { $set: { status: "active", reserved: null } })
        await ledger({ tenantId: tenant._id, customerId: c.customerId, kind: "coupon_released", couponId: c._id, note: "conciliado" })
    }
}

// 2) Cumpleaños: los que cumplen dentro de daysBefore días (fecha del local)
async function birthdays(tenant, tz) {
    const cfg = settingsOf(tenant).coupons?.birthday
    if (!cfg?.enabled) return
    const target = dayIn(tz, new Date(Date.now() + cfg.daysBefore * DAY))
    const [year, month, day] = target.split("-").map(Number)
    const leap = (y) => (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0
    // El 29/2 en años no bisiestos se festeja el 28/2
    const days = month === 2 && day === 28 && !leap(year) ? [28, 29] : [day]
    const list = await Customer.find({
        status: "active", "club.joined": true, "birthday.month": month, "birthday.day": { $in: days }, lastBirthdayYear: { $ne: year },
    }).select("_id").limit(BATCH).lean()
    for (const c of list) {
        const mark = await Customer.updateOne({ _id: c._id, lastBirthdayYear: { $ne: year } }, { $set: { lastBirthdayYear: year } })
        if (!(mark.modifiedCount ?? mark.matchedCount)) continue
        const coupon = await issueCoupon({ tenant, customerId: c._id, source: "birthday", key: `birthday:${c._id}:${year}`, reward: cfg.reward, minSpendCents: cfg.minSpendCents, validDays: cfg.validDays, tz })
        if (coupon) { await mailCoupon(tenant, c._id, coupon); await sleep(MAIL_PAUSE_MS) }
    }
}

// 3) Te extrañamos: vino alguna vez, no volvió en afterDays y pasó el descanso
async function winback(tenant, tz) {
    const cfg = settingsOf(tenant).coupons?.winback
    if (!cfg?.enabled) return
    const now = Date.now()
    const cutoff = new Date(now - cfg.afterDays * DAY)
    const rest = new Date(now - cfg.cooldownDays * DAY)
    const filter = {
        status: "active", "club.joined": true, visits: { $gte: 1 }, lastVisitAt: { $lte: cutoff },
        $or: [{ lastWinbackAt: null }, { lastWinbackAt: { $lte: rest } }],
    }
    const list = await Customer.find(filter).select("_id").limit(BATCH).lean()
    const today = dayIn(tz)
    for (const c of list) {
        const mark = await Customer.updateOne({ _id: c._id, ...filter }, { $set: { lastWinbackAt: new Date() } })
        if (!(mark.modifiedCount ?? mark.matchedCount)) continue
        const coupon = await issueCoupon({ tenant, customerId: c._id, source: "winback", key: `winback:${c._id}:${today}`, reward: cfg.reward, minSpendCents: cfg.minSpendCents, validDays: WINBACK_VALID_DAYS, tz })
        if (coupon) { await mailCoupon(tenant, c._id, coupon); await sleep(MAIL_PAUSE_MS) }
    }
}

// 4) Puntos y sellos que vencen por inactividad (desde la última visita o el alta)
async function expireBalances(tenant) {
    const s = settingsOf(tenant)
    const run = async (days, field, kind) => {
        if (!days) return
        const cutoff = new Date(Date.now() - days * DAY)
        const filter = {
            status: "active", "club.joined": true, [field]: { $gt: 0 },
            $or: [{ lastVisitAt: { $lte: cutoff } }, { lastVisitAt: null, "club.joinedAt": { $lte: cutoff } }],
        }
        const list = await Customer.find(filter).select("_id").limit(BATCH).lean()
        for (const c of list) {
            const before = await Customer.findOneAndUpdate({ _id: c._id, ...filter }, { $set: { [field]: 0 } }, { returnDocument: "before" }).select(field).lean()
            if (before) await ledger({ tenantId: tenant._id, customerId: c._id, kind, delta: -(before[field] || 0), note: `sin visitas en ${days} días` })
        }
    }
    if (s.points?.enabled) await run(s.points.expireDays, "points", "points_expire")
    if (s.stamps?.enabled) await run(s.stamps.stampsExpireDays, "stamps", "stamp_expire")
}

async function runOnce() {
    const tenant = await loadTenant(true)
    if (!tenant) return
    await withLock(tenant._id, async () => {
        await expireCoupons()
        await settleReserved(tenant)
        if (!moduleOn(tenant)) return
        const tz = await clubTimezone()
        await birthdays(tenant, tz)
        await winback(tenant, tz)
        await expireBalances(tenant)
    })
}

let timer = null
function start() {
    if (timer || process.env.NODE_ENV === "test") return
    const tick = () => runOnce().catch((e) => console.error("Club · proceso programado 🔴", e?.message))
    setTimeout(tick, FIRST_RUN_MS).unref?.()
    timer = setInterval(tick, EVERY_MS)
    timer.unref?.()
}

module.exports = { start, runOnce }