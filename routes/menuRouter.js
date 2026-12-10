// ─────────────────────────────────────────────────────────────────────────────
// Carta y menús del restaurante (panel del dueño, pestañas Carta y Menús).
//
// Mismas guardas que adminRouter (ownerGuards: token verificado + rol admin +
// dueño activo). Todo se busca con { _id, tenantId }: lo de otro restaurante
// da 404. Lo que toca plata (alta de plato, precio, extras con precio, borrar,
// menús) lleva la clave de firma del dueño; nombres, alérgenos, orden y fotos
// no, para que cargar la carta no sea una tortura.
// Fotos: hasta 5 por plato, con portada y foto por variante. Subida firmada a
// Cloudinary (preset product-images); al quitar una foto o borrar el plato,
// también se borra de Cloudinary.
// Precios en la unidad mínima de la moneda (enteros). El total de cada pedido
// lo calcula el back desde la base, nunca desde lo que mande un front.
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const { z } = require("zod")
const { rateLimit } = require("express-rate-limit")
const menuRouter = express.Router()

const Branch = require("../models/BranchSchema")
const { MenuCategory, MenuItem, LANGUAGES, ALLERGENS, COURSES, STATIONS, LIMITS, IMAGE_KEY } = require("../models/MenuItemSchema")
const MenuSet = require("../models/MenuSetSchema")
const { serverCurrency } = require("../models/TenantSchema")
const { audit } = require("../middleware/requireSignature")
const { ownerGuards, ownerSign, validId } = require("../middleware/ownerGuard")
const { line, objectId, badRequest } = require("../utils/validators")
const cloudinary = require("../utils/cloudinary")

const SET_LIMITS = MenuSet.LIMITS
const KEY = /^[a-z0-9-]{1,24}$/
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/
const IMAGE_SECTION = "menu"
const MAX_IMAGES = LIMITS.images

// ─── Esquemas ─────────────────────────────────────────────────────────────────
const text = (max) => z.string().trim().max(max).refine((v) => !/[\u0000-\u001F\u007F]/.test(v), "Caracteres inválidos")
// { es, en, de, it, fr }: solo idiomas conocidos; con required, al menos uno con texto
const i18n = (max, required) =>
    z.strictObject(Object.fromEntries(LANGUAGES.map((l) => [l, text(max).optional()])))
        .refine((v) => !required || LANGUAGES.some((l) => v[l]), "Falta el nombre en al menos un idioma")
        .transform((v) => Object.fromEntries(Object.entries(v).filter(([, s]) => s)))
const cents = (max) => z.number().int().min(0).max(max)
const branchList = z.array(objectId).max(20)

const optionSchema = z.strictObject({
    key: z.string().regex(KEY),
    names: i18n(LIMITS.name, true),
    priceDeltaCents: z.number().int().min(-LIMITS.maxDeltaCents).max(LIMITS.maxDeltaCents).default(0),
})
const groupSchema = z.strictObject({
    key: z.string().regex(KEY),
    names: i18n(LIMITS.name, true),
    min: z.number().int().min(0).max(LIMITS.options),
    max: z.number().int().min(1).max(LIMITS.options),
    options: z.array(optionSchema).min(1).max(LIMITS.options),
}).refine((g) => g.min <= g.max && g.max <= g.options.length, "Mínimo y máximo no cuadran con las opciones")
  .refine((g) => new Set(g.options.map((o) => o.key)).size === g.options.length, "Opciones repetidas")
const groupsSchema = z.array(groupSchema).max(LIMITS.groups)
    .refine((gs) => new Set(gs.map((g) => g.key)).size === gs.length, "Grupos repetidos")

const itemFields = {
    categoryId: objectId,
    names: i18n(LIMITS.name, true),
    descriptions: i18n(LIMITS.description, false),
    priceCents: cents(LIMITS.maxPriceCents),
    course: z.enum(COURSES),
    station: z.enum(STATIONS),
    allergens: z.array(z.enum(ALLERGENS)).max(ALLERGENS.length),
    diet: z.strictObject({ vegetarian: z.boolean(), vegan: z.boolean(), glutenFree: z.boolean() }),
    modifierGroups: groupsSchema,
    branchIds: branchList,
}
const itemCreateSchema = z.strictObject({
    ...itemFields,
    descriptions: itemFields.descriptions.optional(),
    course: itemFields.course.optional(),
    station: itemFields.station.optional(),
    allergens: itemFields.allergens.optional(),
    diet: itemFields.diet.optional(),
    modifierGroups: itemFields.modifierGroups.optional(),
    branchIds: itemFields.branchIds.optional(),
})
const itemPatchSchema = z.strictObject(Object.fromEntries(Object.entries(itemFields).map(([k, v]) => [k, v.optional()])))
    .refine((v) => Object.keys(v).length > 0, "Sin cambios")

const categorySchema = z.strictObject({ names: i18n(LIMITS.name, true) })
const categoryPatchSchema = z.strictObject({ names: i18n(LIMITS.name, true).optional(), active: z.boolean().optional() })
    .refine((v) => Object.keys(v).length > 0, "Sin cambios")
const orderSchema = z.strictObject({ ids: z.array(objectId).min(1).max(LIMITS.items) })
const itemOrderSchema = z.strictObject({ categoryId: objectId, ids: z.array(objectId).min(1).max(LIMITS.items) })

const stepSchema = z.strictObject({
    key: z.string().regex(KEY),
    names: i18n(SET_LIMITS.name, true),
    min: z.number().int().min(0).max(SET_LIMITS.itemsPerStep),
    max: z.number().int().min(1).max(SET_LIMITS.itemsPerStep),
    itemIds: z.array(objectId).min(1).max(SET_LIMITS.itemsPerStep),
}).refine((s) => s.min <= s.max && s.max <= s.itemIds.length, "Mínimo y máximo no cuadran con los platos")
const setFields = {
    names: i18n(SET_LIMITS.name, true),
    descriptions: i18n(SET_LIMITS.description, false),
    priceCents: cents(SET_LIMITS.maxPriceCents),
    steps: z.array(stepSchema).min(1).max(SET_LIMITS.steps)
        .refine((ss) => new Set(ss.map((s) => s.key)).size === ss.length, "Pasos repetidos"),
    days: z.array(z.number().int().min(0).max(6)).min(1).max(7)
        .refine((d) => new Set(d).size === d.length, "Días repetidos"),
    from: z.string().regex(HHMM).nullable(),
    to: z.string().regex(HHMM).nullable(),
    branchIds: branchList,
}
const withHours = (s) => s.refine((v) => (v.from == null) === (v.to == null), "Poné desde y hasta, o ninguno")
const setCreateSchema = withHours(z.strictObject({
    ...setFields,
    descriptions: setFields.descriptions.optional(),
    days: setFields.days.optional(),
    from: setFields.from.optional(),
    to: setFields.to.optional(),
    branchIds: setFields.branchIds.optional(),
}))
const setPatchSchema = withHours(z.strictObject(Object.fromEntries(Object.entries(setFields).map(([k, v]) => [k, v.optional()]))))
    .refine((v) => Object.keys(v).length > 0, "Sin cambios")
const statusSchema = z.strictObject({ active: z.boolean() })

// ─── Ayudas ───────────────────────────────────────────────────────────────────
const unique = (list) => [...new Set(list.map(String))]

// La clave solo cuando el cambio toca plata. Si no hace falta, el pin se descarta.
const signIf = (needsPin, section) => (req, res, next) => {
    if (needsPin(req.body || {})) return ownerSign(section)(req, res, next)
    if (req.body) delete req.body.pin
    next()
}
const touchesPrice = (b) => b.priceCents !== undefined || b.modifierGroups !== undefined

// Locales que existen en ESTE restaurante (nunca de otro)
async function ownBranches(tenantId, ids) {
    if (!ids?.length) return []
    const wanted = unique(ids)
    const found = await Branch.countDocuments({ _id: { $in: wanted }, tenantId })
    return found === wanted.length ? wanted : null
}
async function ownCategory(tenantId, categoryId) {
    return MenuCategory.findOne({ _id: categoryId, tenantId }).select("_id").lean()
}
async function ownItems(tenantId, ids) {
    const wanted = unique(ids)
    const found = await MenuItem.countDocuments({ _id: { $in: wanted }, tenantId })
    return found === wanted.length
}

// Límite de firmas de subida por dueño (cada foto ocupa espacio en Cloudinary)
const imageLimiter = rateLimit({
    windowMs: 60 * 60 * 1000, limit: 120, standardHeaders: "draft-8", legacyHeaders: false,
    keyGenerator: (req) => `owner:${req.user.uid}`,
    message: { code: "TOO_MANY_REQUESTS" },
})

// Fotos del plato. Los platos viejos tienen una sola foto en "image" y todavía no
// tienen galería: se muestran igual y pasan a la galería la primera vez que se tocan.
const keyOfImage = (img) => img.key || cloudinary.keyOf(img.publicId)
const galleryOf = (i) => (i.images?.length ? i.images : i.image?.publicId ? [{ ...i.image, key: keyOfImage(i.image) }] : [])
const coverKeyOf = (i) => (i.image?.publicId ? keyOfImage(i.image) : null)
const imagesOut = (i) => galleryOf(i).map((g) => ({
    key: keyOfImage(g), url: cloudinary.imageUrl(g), thumbUrl: cloudinary.imageUrl(g, "c_fill,w_160,h_120,f_auto,q_auto"),
}))

const itemOut = (i) => ({
    id: String(i._id), categoryId: String(i.categoryId), names: i.names || {}, descriptions: i.descriptions || {},
    priceCents: i.priceCents, course: i.course, station: i.station, allergens: i.allergens || [],
    diet: { vegetarian: !!i.diet?.vegetarian, vegan: !!i.diet?.vegan, glutenFree: !!i.diet?.glutenFree },
    modifierGroups: i.modifierGroups || [], branchIds: (i.branchIds || []).map(String),
    active: i.active, position: i.position, imageUrl: cloudinary.imageUrl(i.image), hasImage: !!i.image,
    images: imagesOut(i), coverKey: coverKeyOf(i),
})
const setOut = (s) => ({
    id: String(s._id), names: s.names || {}, descriptions: s.descriptions || {}, priceCents: s.priceCents,
    steps: (s.steps || []).map((st) => ({ key: st.key, names: st.names, min: st.min, max: st.max, itemIds: st.itemIds.map(String) })),
    days: s.days, from: s.from, to: s.to, branchIds: (s.branchIds || []).map(String), active: s.active, position: s.position,
})
const fail = (res, label, error) => {
    console.error(`${label} 🔴`, error?.message)
    if (error?.name === "ValidationError") return res.status(400).json({ code: "VALIDATION_ERROR" })
    return res.status(500).json({ code: "INTERNAL_ERROR" })
}

// ═════════════════════════════════════════════════════════════════════════════
//  Lectura
// ═════════════════════════════════════════════════════════════════════════════
menuRouter.get("/admin/menu", ...ownerGuards, async (req, res) => {
    try {
        const tenantId = req.tenant.tenantId
        const [categories, items, sets, branches] = await Promise.all([
            MenuCategory.find({ tenantId }).sort({ position: 1, createdAt: 1 }).limit(LIMITS.categories).lean(),
            MenuItem.find({ tenantId }).sort({ position: 1, createdAt: 1 }).limit(LIMITS.items).lean(),
            MenuSet.find({ tenantId }).sort({ position: 1, createdAt: 1 }).limit(SET_LIMITS.sets).lean(),
            Branch.find({ tenantId, status: "active" }).select("languages").lean(),
        ])
        const languages = LANGUAGES.filter((l) => branches.some((b) => (b.languages || []).includes(l)))
        res.set("Cache-Control", "no-store")
        return res.status(200).json({
            currency: serverCurrency(),
            languages: languages.length ? languages : ["es"],
            allergens: ALLERGENS, courses: COURSES, stations: STATIONS,
            limits: { ...LIMITS, sets: SET_LIMITS.sets, steps: SET_LIMITS.steps, itemsPerStep: SET_LIMITS.itemsPerStep },
            images: { enabled: cloudinary.enabled(), maxBytes: cloudinary.MAX_BYTES, formats: cloudinary.FORMATS, max: MAX_IMAGES },
            categories: categories.map((c) => ({ id: String(c._id), names: c.names || {}, active: c.active, position: c.position })),
            items: items.map(itemOut),
            sets: sets.map(setOut),
        })
    } catch (error) {
        return fail(res, "Menu get", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Categorías (sin clave: no tocan precios)
// ═════════════════════════════════════════════════════════════════════════════
menuRouter.post("/admin/menu/categories", ...ownerGuards, async (req, res) => {
    const parsed = categorySchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    try {
        const tenantId = req.tenant.tenantId
        const count = await MenuCategory.countDocuments({ tenantId })
        if (count >= LIMITS.categories) return res.status(409).json({ code: "CATEGORY_LIMIT", max: LIMITS.categories })
        const c = await MenuCategory.create({ tenantId, names: parsed.data.names, position: count, createdBy: req.user.uid })
        await audit(req, "carta", "ok", `categoría nueva ${c._id}`)
        return res.status(201).json({ categoryId: String(c._id) })
    } catch (error) {
        return fail(res, "Menu create category", error)
    }
})

menuRouter.patch("/admin/menu/categories/:categoryId", ...ownerGuards, validId("categoryId"), async (req, res) => {
    const parsed = categoryPatchSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    try {
        const r = await MenuCategory.updateOne({ _id: req.params.categoryId, tenantId: req.tenant.tenantId }, { $set: parsed.data }, { runValidators: true })
        if (!r.matchedCount) return res.status(404).json({ code: "NOT_FOUND" })
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Menu patch category", error)
    }
})

// Orden: la lista tiene que ser exactamente las categorías del restaurante
menuRouter.post("/admin/menu/categories/order", ...ownerGuards, async (req, res) => {
    const parsed = orderSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    try {
        const tenantId = req.tenant.tenantId
        const ids = unique(parsed.data.ids)
        const total = await MenuCategory.countDocuments({ tenantId })
        const mine = await MenuCategory.countDocuments({ tenantId, _id: { $in: ids } })
        if (ids.length !== parsed.data.ids.length || mine !== ids.length || total !== ids.length) return res.status(400).json({ code: "ORDER_MISMATCH" })
        await MenuCategory.bulkWrite(ids.map((id, position) => ({ updateOne: { filter: { _id: id, tenantId }, update: { $set: { position } } } })))
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Menu order categories", error)
    }
})

// Borrar: solo vacía (los platos se mueven o se borran antes)
menuRouter.delete("/admin/menu/categories/:categoryId", ...ownerGuards, validId("categoryId"), async (req, res) => {
    try {
        const tenantId = req.tenant.tenantId
        const used = await MenuItem.countDocuments({ tenantId, categoryId: req.params.categoryId })
        if (used) return res.status(409).json({ code: "CATEGORY_NOT_EMPTY", items: used })
        const r = await MenuCategory.deleteOne({ _id: req.params.categoryId, tenantId })
        if (!r.deletedCount) return res.status(404).json({ code: "NOT_FOUND" })
        await audit(req, "carta", "ok", `categoría borrada ${req.params.categoryId}`)
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Menu delete category", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Platos
// ═════════════════════════════════════════════════════════════════════════════
menuRouter.post("/admin/menu/items", ...ownerGuards, ownerSign("carta"), async (req, res) => {
    const parsed = itemCreateSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const d = parsed.data
    try {
        const tenantId = req.tenant.tenantId
        if (!(await ownCategory(tenantId, d.categoryId))) return res.status(400).json({ code: "INVALID_CATEGORY" })
        const branchIds = await ownBranches(tenantId, d.branchIds)
        if (!branchIds) return res.status(400).json({ code: "INVALID_BRANCHES" })
        const count = await MenuItem.countDocuments({ tenantId })
        if (count >= LIMITS.items) return res.status(409).json({ code: "ITEM_LIMIT", max: LIMITS.items })
        const position = await MenuItem.countDocuments({ tenantId, categoryId: d.categoryId })

        const item = await MenuItem.create({
            tenantId, categoryId: d.categoryId, names: d.names, descriptions: d.descriptions || {},
            priceCents: d.priceCents, course: d.course || "principal", station: d.station || "cocina",
            allergens: unique(d.allergens || []), diet: d.diet || {}, modifierGroups: d.modifierGroups || [],
            branchIds, position, createdBy: req.user.uid, updatedBy: req.user.uid,
        })
        await audit(req, "carta", "ok", `plato nuevo ${item._id} · ${d.priceCents}`)
        return res.status(201).json({ itemId: String(item._id) })
    } catch (error) {
        return fail(res, "Menu create item", error)
    }
})

// Edición: precio y extras con clave; el resto sin clave
menuRouter.patch("/admin/menu/items/:itemId", ...ownerGuards, validId("itemId"), signIf(touchesPrice, "carta"), async (req, res) => {
    const parsed = itemPatchSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const d = parsed.data
    try {
        const tenantId = req.tenant.tenantId
        const set = { ...d, updatedBy: req.user.uid }
        if (d.categoryId && !(await ownCategory(tenantId, d.categoryId))) return res.status(400).json({ code: "INVALID_CATEGORY" })
        if (d.branchIds) {
            const ids = await ownBranches(tenantId, d.branchIds)
            if (!ids) return res.status(400).json({ code: "INVALID_BRANCHES" })
            set.branchIds = ids
        }
        if (d.allergens) set.allergens = unique(d.allergens)

        // Las fotos de las variantes no viajan en este pedido (se eligen aparte, sin clave):
        // se conservan las que ya tenía cada opción que sigue existiendo.
        const filter = { _id: req.params.itemId, tenantId }
        if (d.modifierGroups) {
            const cur = await MenuItem.findOne(filter).select("modifierGroups images image updatedAt").lean()
            if (!cur) return res.status(404).json({ code: "NOT_FOUND" })
            const keys = new Set(galleryOf(cur).map(keyOfImage))
            const prev = new Map()
            for (const g of cur.modifierGroups || []) for (const o of g.options || []) if (o.imageKey) prev.set(`${g.key}/${o.key}`, o.imageKey)
            set.modifierGroups = d.modifierGroups.map((g) => ({
                ...g, options: g.options.map((o) => { const k = prev.get(`${g.key}/${o.key}`); return { ...o, imageKey: k && keys.has(k) ? k : null } }),
            }))
            filter.updatedAt = cur.updatedAt // si alguien lo cambió en el medio, no se pisa
        }

        const before = await MenuItem.findOneAndUpdate(filter, { $set: set }, { runValidators: true })
            .select("priceCents").lean()
        if (!before) return res.status(d.modifierGroups ? 409 : 404).json({ code: d.modifierGroups ? "ITEM_CHANGED" : "NOT_FOUND" })
        if (touchesPrice(d)) {
            const what = d.priceCents !== undefined ? `precio ${before.priceCents} → ${d.priceCents}` : "extras con precio"
            await audit(req, "carta", "ok", `plato ${req.params.itemId}: ${what}`)
        }
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Menu patch item", error)
    }
})

// Mostrar / ocultar en la carta (sin clave: no cambia precios)
menuRouter.post("/admin/menu/items/:itemId/status", ...ownerGuards, validId("itemId"), async (req, res) => {
    const parsed = statusSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    try {
        const r = await MenuItem.updateOne({ _id: req.params.itemId, tenantId: req.tenant.tenantId }, { $set: { active: parsed.data.active, updatedBy: req.user.uid } })
        if (!r.matchedCount) return res.status(404).json({ code: "NOT_FOUND" })
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Menu item status", error)
    }
})

menuRouter.post("/admin/menu/items/order", ...ownerGuards, async (req, res) => {
    const parsed = itemOrderSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    try {
        const tenantId = req.tenant.tenantId
        const { categoryId } = parsed.data
        const ids = unique(parsed.data.ids)
        const total = await MenuItem.countDocuments({ tenantId, categoryId })
        const mine = await MenuItem.countDocuments({ tenantId, categoryId, _id: { $in: ids } })
        if (ids.length !== parsed.data.ids.length || mine !== ids.length || total !== ids.length) return res.status(400).json({ code: "ORDER_MISMATCH" })
        await MenuItem.bulkWrite(ids.map((id, position) => ({ updateOne: { filter: { _id: id, tenantId, categoryId }, update: { $set: { position } } } })))
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Menu order items", error)
    }
})

// Borrar (con clave). Si está en un menú, primero hay que sacarlo de ahí.
menuRouter.post("/admin/menu/items/:itemId/delete", ...ownerGuards, validId("itemId"), ownerSign("carta"), async (req, res) => {
    try {
        const tenantId = req.tenant.tenantId
        const inSets = await MenuSet.countDocuments({ tenantId, "steps.itemIds": req.params.itemId })
        if (inSets) return res.status(409).json({ code: "ITEM_IN_SET", sets: inSets })
        const item = await MenuItem.findOneAndDelete({ _id: req.params.itemId, tenantId }).select("image images").lean()
        if (!item) return res.status(404).json({ code: "NOT_FOUND" })
        // Con el plato se van todas sus fotos de Cloudinary (galería y portada)
        const ids = [...galleryOf(item).map((g) => g.publicId), item.image?.publicId]
        cloudinary.destroyMany(ids, "Cloudinary destroy (plato borrado)")
        await audit(req, "carta", "ok", `plato borrado ${req.params.itemId} · ${new Set(ids.filter(Boolean)).size} fotos`)
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Menu delete item", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Fotos de los platos (Cloudinary firmado, preset product-images)
// ═════════════════════════════════════════════════════════════════════════════
// 1) el back firma la subida PARA UN PLATO (solo si le queda lugar)
// 2) el navegador sube directo a Cloudinary (carpeta, nombre, formatos y preset
//    van firmados: no se pueden cambiar)
// 3) el back consulta la foto a Cloudinary (carpeta, formato, peso ≤ 4 MB,
//    medidas) y recién ahí la suma al plato, con el tope de 5 atómico
// Fotos sin clave de firma: no tocan plata, igual que nombres y alérgenos.
const imageKeyParam = (req, res, next) => (IMAGE_KEY.test(req.params.imageKey || "") ? next() : res.status(404).json({ code: "NOT_FOUND" }))
const imagesOn = (req, res, next) => (cloudinary.enabled() ? next() : res.status(503).json({ code: "IMAGES_DISABLED" }))

// Platos viejos con una sola foto: la pasan a la galería (una vez, sin pisar nada)
async function ensureGallery(tenantId, itemId) {
    const it = await MenuItem.findOne({ _id: itemId, tenantId }).select("image images").lean()
    if (!it) return null
    if (it.images?.length || !it.image?.publicId) return it
    const img = { ...it.image, key: keyOfImage(it.image) }
    await MenuItem.updateOne(
        { _id: itemId, tenantId, "image.publicId": img.publicId, $or: [{ images: { $exists: false } }, { images: { $size: 0 } }] },
        { $set: { images: [img], image: img } }
    )
    return MenuItem.findOne({ _id: itemId, tenantId }).select("image images").lean()
}

// Una foto subida que al final no quedó en ningún plato se borra (no queda basura pagando espacio)
async function dropOrphan(tenantId, publicId) {
    const used = await MenuItem.countDocuments({ tenantId, $or: [{ "images.publicId": publicId }, { "image.publicId": publicId }] })
    if (!used) await cloudinary.destroy(publicId).catch((e) => console.error("Cloudinary destroy (huérfana) 🔴", e?.message))
}

const galleryReply = async (res, tenantId, itemId, status = 200, extra = {}) => {
    const it = await MenuItem.findOne({ _id: itemId, tenantId }).select("image images").lean()
    return res.status(status).json({ images: it ? imagesOut(it) : [], coverKey: it ? coverKeyOf(it) : null, ...extra })
}

// 1) Firma para subir UNA foto a este plato
menuRouter.post("/admin/menu/items/:itemId/image-signature", ...ownerGuards, imageLimiter, validId("itemId"), imagesOn, async (req, res) => {
    try {
        const it = await ensureGallery(req.tenant.tenantId, req.params.itemId)
        if (!it) return res.status(404).json({ code: "NOT_FOUND" })
        if (galleryOf(it).length >= MAX_IMAGES) return res.status(409).json({ code: "IMAGE_LIMIT", max: MAX_IMAGES })
        res.set("Cache-Control", "no-store")
        return res.status(200).json(cloudinary.uploadSignature(req.tenant.tenantId, IMAGE_SECTION))
    } catch (error) {
        return fail(res, "Menu image signature", error)
    }
})

// 3) Sumar la foto ya subida
menuRouter.post("/admin/menu/items/:itemId/images", ...ownerGuards, imageLimiter, validId("itemId"), imagesOn, async (req, res) => {
    const parsed = z.strictObject({ publicId: z.string().max(200) }).safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const tenantId = req.tenant.tenantId
    const itemId = req.params.itemId
    try {
        let checked
        try {
            checked = await cloudinary.verifyUpload(tenantId, IMAGE_SECTION, parsed.data.publicId)
        } catch (error) {
            console.error("Cloudinary inspect 🔴", error?.message)
            return res.status(502).json({ code: "IMAGE_SERVICE_ERROR" })
        }
        if (checked.error) return res.status(400).json({ code: checked.error }) // si no cumplía, verifyUpload ya la borró
        const img = checked.image

        // La misma foto no puede estar en dos platos (ni dos veces en este)
        const taken = await MenuItem.countDocuments({ tenantId, $or: [{ "images.publicId": img.publicId }, { "image.publicId": img.publicId }] })
        if (taken) return res.status(409).json({ code: "IMAGE_IN_USE" })

        const it = await ensureGallery(tenantId, itemId)
        if (!it) { await dropOrphan(tenantId, img.publicId); return res.status(404).json({ code: "NOT_FOUND" }) }

        // Tope atómico: solo entra si todavía no hay 5 (dos subidas a la vez no pasan de 5)
        const r = await MenuItem.updateOne(
            { _id: itemId, tenantId, [`images.${MAX_IMAGES - 1}`]: { $exists: false }, "images.key": { $ne: img.key } },
            { $push: { images: img }, $set: { updatedBy: req.user.uid } },
            { runValidators: true }
        )
        if (!r.modifiedCount) {
            await dropOrphan(tenantId, img.publicId)
            return res.status(409).json({ code: "IMAGE_LIMIT", max: MAX_IMAGES })
        }
        // Si el plato no tenía portada, esta pasa a serlo
        await MenuItem.updateOne({ _id: itemId, tenantId, image: null }, { $set: { image: img } })
        return galleryReply(res, tenantId, itemId, 201)
    } catch (error) {
        return fail(res, "Menu add image", error)
    }
})

// Elegir la portada (la que se ve en la carta y en la sala)
menuRouter.post("/admin/menu/items/:itemId/images/:imageKey/cover", ...ownerGuards, validId("itemId"), imageKeyParam, async (req, res) => {
    const tenantId = req.tenant.tenantId
    try {
        const it = await ensureGallery(tenantId, req.params.itemId)
        if (!it) return res.status(404).json({ code: "NOT_FOUND" })
        const img = galleryOf(it).find((g) => keyOfImage(g) === req.params.imageKey)
        if (!img) return res.status(404).json({ code: "NOT_FOUND" })
        // Solo si la foto sigue en el plato en ese momento
        const r = await MenuItem.updateOne({ _id: req.params.itemId, tenantId, "images.key": img.key }, { $set: { image: img, updatedBy: req.user.uid } })
        if (!r.matchedCount) return res.status(404).json({ code: "NOT_FOUND" })
        return galleryReply(res, tenantId, req.params.itemId)
    } catch (error) {
        return fail(res, "Menu cover image", error)
    }
})

// Quitar una foto: sale del plato, de las variantes que la usaban, y de Cloudinary
menuRouter.post("/admin/menu/items/:itemId/images/:imageKey/delete", ...ownerGuards, validId("itemId"), imageKeyParam, async (req, res) => {
    const tenantId = req.tenant.tenantId
    const itemId = req.params.itemId
    const key = req.params.imageKey
    try {
        if (!(await ensureGallery(tenantId, itemId))) return res.status(404).json({ code: "NOT_FOUND" })
        const before = await MenuItem.findOneAndUpdate(
            { _id: itemId, tenantId, "images.key": key },
            { $pull: { images: { key } }, $set: { updatedBy: req.user.uid } }
        ).select("images image").lean()
        if (!before) return res.status(404).json({ code: "NOT_FOUND" })
        const removed = before.images.find((g) => g.key === key)

        // Si era la portada, pasa a serlo la primera que queda (o ninguna)
        if (before.image?.publicId === removed.publicId) {
            const now = await MenuItem.findOne({ _id: itemId, tenantId }).select("images").lean()
            await MenuItem.updateOne({ _id: itemId, tenantId, "image.publicId": removed.publicId }, { $set: { image: now?.images?.[0] || null } })
        }
        // Las variantes que la usaban quedan sin foto
        await MenuItem.updateOne(
            { _id: itemId, tenantId },
            { $set: { "modifierGroups.$[].options.$[o].imageKey": null } },
            { arrayFilters: [{ "o.imageKey": key }] }
        )
        // Y se borra de Cloudinary. Si Cloudinary falla, la foto ya no está en el plato; queda en el log para borrarla a mano.
        let cleanup = "ok"
        try { await cloudinary.destroy(removed.publicId) } catch (e) { cleanup = "pending"; console.error("Cloudinary destroy 🔴", removed.publicId, e?.message) }
        await audit(req, "carta", "ok", `foto quitada del plato ${itemId}${cleanup === "ok" ? "" : " (Cloudinary pendiente)"}`)
        return galleryReply(res, tenantId, itemId, 200, { cleanup })
    } catch (error) {
        return fail(res, "Menu delete image", error)
    }
})

// Foto de una variante (una opción de un grupo): una de las fotos del plato, o ninguna
const variantImageSchema = z.strictObject({
    groupKey: z.string().regex(KEY),
    optionKey: z.string().regex(KEY),
    imageKey: z.string().regex(IMAGE_KEY).nullable(),
})
menuRouter.post("/admin/menu/items/:itemId/variant-image", ...ownerGuards, validId("itemId"), async (req, res) => {
    const parsed = variantImageSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const { groupKey, optionKey, imageKey } = parsed.data
    const tenantId = req.tenant.tenantId
    try {
        if (!(await ensureGallery(tenantId, req.params.itemId))) return res.status(404).json({ code: "NOT_FOUND" })
        // En la misma operación: el grupo y la opción existen, y la foto es de ESTE plato
        const r = await MenuItem.updateOne(
            {
                _id: req.params.itemId, tenantId,
                modifierGroups: { $elemMatch: { key: groupKey, "options.key": optionKey } },
                ...(imageKey ? { "images.key": imageKey } : {}),
            },
            { $set: { "modifierGroups.$[g].options.$[o].imageKey": imageKey, updatedBy: req.user.uid } },
            { arrayFilters: [{ "g.key": groupKey }, { "o.key": optionKey }], runValidators: true }
        )
        if (!r.matchedCount) return res.status(404).json({ code: "NOT_FOUND" })
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Menu variant image", error)
    }
})

// ═════════════════════════════════════════════════════════════════════════════
//  Menús con precio cerrado
// ═════════════════════════════════════════════════════════════════════════════
menuRouter.post("/admin/menu/sets", ...ownerGuards, ownerSign("menus"), async (req, res) => {
    const parsed = setCreateSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const d = parsed.data
    try {
        const tenantId = req.tenant.tenantId
        const count = await MenuSet.countDocuments({ tenantId })
        if (count >= SET_LIMITS.sets) return res.status(409).json({ code: "SET_LIMIT", max: SET_LIMITS.sets })
        if (!(await ownItems(tenantId, d.steps.flatMap((s) => s.itemIds)))) return res.status(400).json({ code: "INVALID_ITEMS" })
        const branchIds = await ownBranches(tenantId, d.branchIds)
        if (!branchIds) return res.status(400).json({ code: "INVALID_BRANCHES" })

        const s = await MenuSet.create({
            tenantId, names: d.names, descriptions: d.descriptions || {}, priceCents: d.priceCents,
            steps: d.steps.map((st) => ({ ...st, itemIds: unique(st.itemIds) })),
            days: d.days || [0, 1, 2, 3, 4, 5, 6], from: d.from ?? null, to: d.to ?? null,
            branchIds, position: count, createdBy: req.user.uid, updatedBy: req.user.uid,
        })
        await audit(req, "menus", "ok", `menú nuevo ${s._id} · ${d.priceCents}`)
        return res.status(201).json({ setId: String(s._id) })
    } catch (error) {
        return fail(res, "Menu create set", error)
    }
})

menuRouter.patch("/admin/menu/sets/:setId", ...ownerGuards, validId("setId"), signIf((b) => b.priceCents !== undefined, "menus"), async (req, res) => {
    const parsed = setPatchSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    const d = parsed.data
    try {
        const tenantId = req.tenant.tenantId
        const set = { ...d, updatedBy: req.user.uid }
        if (d.steps) {
            if (!(await ownItems(tenantId, d.steps.flatMap((s) => s.itemIds)))) return res.status(400).json({ code: "INVALID_ITEMS" })
            set.steps = d.steps.map((st) => ({ ...st, itemIds: unique(st.itemIds) }))
        }
        if (d.branchIds) {
            const ids = await ownBranches(tenantId, d.branchIds)
            if (!ids) return res.status(400).json({ code: "INVALID_BRANCHES" })
            set.branchIds = ids
        }
        const before = await MenuSet.findOneAndUpdate({ _id: req.params.setId, tenantId }, { $set: set }, { runValidators: true }).select("priceCents").lean()
        if (!before) return res.status(404).json({ code: "NOT_FOUND" })
        if (d.priceCents !== undefined) await audit(req, "menus", "ok", `menú ${req.params.setId}: precio ${before.priceCents} → ${d.priceCents}`)
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Menu patch set", error)
    }
})

menuRouter.post("/admin/menu/sets/:setId/status", ...ownerGuards, validId("setId"), async (req, res) => {
    const parsed = statusSchema.safeParse(req.body)
    if (!parsed.success) return badRequest(res, parsed.error)
    try {
        const r = await MenuSet.updateOne({ _id: req.params.setId, tenantId: req.tenant.tenantId }, { $set: { active: parsed.data.active, updatedBy: req.user.uid } })
        if (!r.matchedCount) return res.status(404).json({ code: "NOT_FOUND" })
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Menu set status", error)
    }
})

menuRouter.post("/admin/menu/sets/:setId/delete", ...ownerGuards, validId("setId"), ownerSign("menus"), async (req, res) => {
    try {
        const r = await MenuSet.deleteOne({ _id: req.params.setId, tenantId: req.tenant.tenantId })
        if (!r.deletedCount) return res.status(404).json({ code: "NOT_FOUND" })
        await audit(req, "menus", "ok", `menú borrado ${req.params.setId}`)
        return res.status(200).json({ ok: true })
    } catch (error) {
        return fail(res, "Menu delete set", error)
    }
})

module.exports = menuRouter