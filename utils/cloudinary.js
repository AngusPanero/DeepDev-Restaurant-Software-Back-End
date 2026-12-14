// ─────────────────────────────────────────────────────────────────────────────
// Cloudinary sin SDK (solo crypto + fetch de Node): subidas FIRMADAS.
//
//   1. El back firma: public_id lo elige el servidor (carpeta del restaurante
//      + nombre al azar) y allowed_formats queda dentro de la firma. Nadie puede
//      subir a otra carpeta, pisar una imagen ajena ni mandar SVG o HTML.
//   2. El navegador sube el archivo directo a Cloudinary con esa firma.
//   3. Antes de guardar la imagen en un plato, el back la consulta a la API de
//      Cloudinary y comprueba carpeta, formato, peso y medidas. Si no cumple,
//      la borra. La URL que se muestra la arma el back, nunca el cliente.
//
// Variables: CLOUDINARY_CLOUD_NAME, CLOUDINARY_API_KEY, CLOUDINARY_API_SECRET.
// Sin ellas, las fotos quedan apagadas (503) y el resto de la carta funciona.
// Preset de subida: "product-images" (o CLOUDINARY_UPLOAD_PRESET). Tiene que ser
// de modo SIGNED en Cloudinary: va dentro de la firma, así que nadie puede
// usarlo sin pasar por el back.
// ─────────────────────────────────────────────────────────────────────────────
const crypto = require("crypto")

const FORMATS = ["jpg", "png", "webp"]
const MAX_BYTES = 4 * 1024 * 1024 // 4 MB
const MAX_SIDE = 6000
const TIMEOUT_MS = 8000
const SIGNATURE_TTL_S = 10 * 60 // Cloudinary rechaza firmas de más de 1 h; acá vencen antes
const PRESET = /^[a-z0-9_-]{1,64}$/i

const env = () => ({
    cloud: String(process.env.CLOUDINARY_CLOUD_NAME || "").trim(),
    key: String(process.env.CLOUDINARY_API_KEY || "").trim(),
    secret: String(process.env.CLOUDINARY_API_SECRET || "").trim(),
    preset: String(process.env.CLOUDINARY_UPLOAD_PRESET || "product-images").trim(),
})
const enabled = () => {
    const { cloud, key, secret } = env()
    return /^[a-z0-9_-]{1,64}$/i.test(cloud) && !!key && !!secret && PRESET.test(env().preset)
}

// Firma de Cloudinary: parámetros ordenados "a=1&b=2" + secret → SHA-1
const sign = (params) => {
    const base = Object.keys(params).sort().map((k) => `${k}=${params[k]}`).join("&")
    return crypto.createHash("sha1").update(base + env().secret).digest("hex")
}

// Carpeta de cada restaurante (y sección): lo único donde puede subir
const folderFor = (tenantId, section) => `rest/${String(tenantId)}/${section}`

function uploadSignature(tenantId, section) {
    const { cloud, key, preset } = env()
    const timestamp = Math.floor(Date.now() / 1000)
    const publicId = `${folderFor(tenantId, section)}/${crypto.randomBytes(12).toString("hex")}`
    // Todo lo que va acá queda firmado: si el navegador cambia carpeta, nombre, formatos o preset, Cloudinary lo rechaza
    const params = { allowed_formats: FORMATS.join(","), overwrite: "false", public_id: publicId, timestamp, upload_preset: preset }
    return {
        uploadUrl: `https://api.cloudinary.com/v1_1/${cloud}/image/upload`,
        fields: { ...params, api_key: key, signature: sign(params) },
        maxBytes: MAX_BYTES,
        formats: FORMATS,
        expiresInSeconds: SIGNATURE_TTL_S,
    }
}

// Datos reales de la imagen según Cloudinary (no según el cliente)
async function inspect(publicId) {
    const { cloud, key, secret } = env()
    const url = `https://api.cloudinary.com/v1_1/${cloud}/resources/image/upload/${publicId.split("/").map(encodeURIComponent).join("/")}`
    const res = await fetch(url, {
        headers: { Authorization: `Basic ${Buffer.from(`${key}:${secret}`).toString("base64")}` },
        signal: AbortSignal.timeout(TIMEOUT_MS),
    })
    if (res.status === 404) return null
    if (!res.ok) throw new Error(`Cloudinary ${res.status}`)
    return res.json()
}

async function destroy(publicId) {
    if (!enabled() || !publicId) return
    const { cloud, key } = env()
    const params = { invalidate: "true", public_id: publicId, timestamp: Math.floor(Date.now() / 1000) }
    const body = new URLSearchParams({ ...Object.fromEntries(Object.entries(params).map(([k, v]) => [k, String(v)])), api_key: key, signature: sign(params) })
    const res = await fetch(`https://api.cloudinary.com/v1_1/${cloud}/image/destroy`, { method: "POST", body, signal: AbortSignal.timeout(TIMEOUT_MS) })
    if (!res.ok) throw new Error(`Cloudinary destroy ${res.status}`)
}

// Comprueba la imagen subida. Devuelve los datos a guardar, o { error }.
// Si la imagen existe pero no cumple, se borra (no queda basura ni contenido raro).
async function verifyUpload(tenantId, section, publicId) {
    const prefix = `${folderFor(tenantId, section)}/`
    if (typeof publicId !== "string" || !publicId.startsWith(prefix) || !/^[a-f0-9]{24}$/.test(publicId.slice(prefix.length))) {
        return { error: "IMAGE_INVALID" }
    }
    const info = await inspect(publicId)
    if (!info) return { error: "IMAGE_NOT_FOUND" }
    const ok = FORMATS.includes(info.format) && info.resource_type === "image"
        && Number(info.bytes) > 0 && Number(info.bytes) <= MAX_BYTES
        && Number(info.width) > 0 && Number(info.width) <= MAX_SIDE
        && Number(info.height) > 0 && Number(info.height) <= MAX_SIDE
    if (!ok) {
        await destroy(publicId).catch((e) => console.error("Cloudinary destroy 🔴", e?.message))
        return { error: "IMAGE_REJECTED" }
    }
    return { image: { key: keyOf(publicId), publicId, version: Number(info.version), format: info.format, width: Number(info.width), height: Number(info.height) } }
}

// Identificador corto de una foto dentro del plato: la parte al azar del nombre
// (las viejas que no la tienen usan un hash del nombre completo)
const keyOf = (publicId) => {
    const tail = String(publicId || "").split("/").pop()
    return /^[a-f0-9]{24}$/.test(tail) ? tail : crypto.createHash("sha1").update(String(publicId)).digest("hex").slice(0, 24)
}

// Borra varias sin cortar si una falla (las que fallan quedan en el log)
async function destroyMany(publicIds, label = "Cloudinary destroy") {
    const ids = [...new Set((publicIds || []).filter(Boolean))]
    const results = await Promise.allSettled(ids.map((id) => destroy(id)))
    results.forEach((r, i) => { if (r.status === "rejected") console.error(`${label} 🔴`, ids[i], r.reason?.message) })
}

// URL de entrega armada por el servidor (recorte y formato automáticos)
const imageUrl = (image, transform = "c_fill,w_640,h_480,f_auto,q_auto") =>
    image?.publicId && enabled()
        ? `https://res.cloudinary.com/${env().cloud}/image/upload/${transform}/v${image.version}/${image.publicId}`
        : null

// ─── Fotos PRIVADAS (entregas de los repartidores) ───────────────────────────
// type "authenticated": no hay URL pública. Al subir, Cloudinary la reduce a
// 1600 px (la re-codifica y le quita los metadatos: GPS, modelo del móvil). Solo
// el servidor la lee (descarga firmada) y la entrega a quien corresponde.
const PRIVATE_TRANSFORM = "c_limit,w_1600,h_1600,q_auto:good"
function privateUploadSignature(tenantId, section) {
    const { cloud, key, preset } = env()
    const timestamp = Math.floor(Date.now() / 1000)
    const publicId = `${folderFor(tenantId, section)}/${crypto.randomBytes(12).toString("hex")}`
    const params = { allowed_formats: FORMATS.join(","), overwrite: "false", public_id: publicId, timestamp, transformation: PRIVATE_TRANSFORM, type: "authenticated", upload_preset: preset }
    return {
        uploadUrl: `https://api.cloudinary.com/v1_1/${cloud}/image/upload`,
        fields: { ...params, api_key: key, signature: sign(params) },
        publicId, maxBytes: MAX_BYTES, formats: FORMATS, expiresInSeconds: SIGNATURE_TTL_S,
    }
}
async function inspectPrivate(publicId) {
    const { cloud, key, secret } = env()
    const url = `https://api.cloudinary.com/v1_1/${cloud}/resources/image/authenticated/${publicId.split("/").map(encodeURIComponent).join("/")}`
    const res = await fetch(url, { headers: { Authorization: `Basic ${Buffer.from(`${key}:${secret}`).toString("base64")}` }, signal: AbortSignal.timeout(TIMEOUT_MS) })
    if (res.status === 404) return null
    if (!res.ok) throw new Error(`Cloudinary ${res.status}`)
    return res.json()
}
async function destroyPrivate(publicId) {
    if (!enabled() || !publicId) return
    const { cloud, key } = env()
    const params = { invalidate: "true", public_id: publicId, timestamp: Math.floor(Date.now() / 1000), type: "authenticated" }
    const body = new URLSearchParams({ ...Object.fromEntries(Object.entries(params).map(([k, v]) => [k, String(v)])), api_key: key, signature: sign(params) })
    const res = await fetch(`https://api.cloudinary.com/v1_1/${cloud}/image/destroy`, { method: "POST", body, signal: AbortSignal.timeout(TIMEOUT_MS) })
    if (!res.ok) throw new Error(`Cloudinary destroy ${res.status}`)
    const out = await res.json().catch(() => ({}))
    // "not found" también cuenta como borrada (ya no existe)
    if (out.result && !["ok", "not found"].includes(out.result)) throw new Error(`Cloudinary destroy ${out.result}`)
}
// Comprueba la foto privada subida (carpeta, formato, tamaño). Si no cumple, la borra.
async function verifyPrivateUpload(tenantId, section, publicId) {
    const prefix = `${folderFor(tenantId, section)}/`
    if (typeof publicId !== "string" || !publicId.startsWith(prefix) || !/^[a-f0-9]{24}$/.test(publicId.slice(prefix.length))) return { error: "IMAGE_INVALID" }
    const info = await inspectPrivate(publicId)
    if (!info) return { error: "IMAGE_NOT_FOUND" }
    const ok = FORMATS.includes(info.format) && info.resource_type === "image" && info.type === "authenticated"
        && Number(info.bytes) > 0 && Number(info.bytes) <= MAX_BYTES && Number(info.width) > 0 && Number(info.height) > 0
    if (!ok) {
        await destroyPrivate(publicId).catch((e) => console.error("Cloudinary destroy 🔴", e?.message))
        return { error: "IMAGE_REJECTED" }
    }
    return { image: { publicId, version: Number(info.version), format: info.format, bytes: Number(info.bytes) } }
}
// Bytes de una foto privada (descarga firmada que vence en 1 min; la URL nunca sale del servidor)
async function readPrivate(publicId, format, maxBytes = MAX_BYTES) {
    const { cloud, key } = env()
    const params = { expires_at: Math.floor(Date.now() / 1000) + 60, format, public_id: publicId, timestamp: Math.floor(Date.now() / 1000), type: "authenticated" }
    const q = new URLSearchParams({ ...Object.fromEntries(Object.entries(params).map(([k, v]) => [k, String(v)])), api_key: key, signature: sign(params) })
    const res = await fetch(`https://api.cloudinary.com/v1_1/${cloud}/image/download?${q}`, { signal: AbortSignal.timeout(TIMEOUT_MS) })
    if (!res.ok) throw new Error(`Cloudinary download ${res.status}`)
    const buf = Buffer.from(await res.arrayBuffer())
    if (buf.length > maxBytes) throw new Error("Cloudinary download demasiado grande")
    return buf
}

module.exports = { enabled, uploadSignature, verifyUpload, destroy, destroyMany, imageUrl, keyOf, MAX_BYTES, FORMATS, privateUploadSignature, verifyPrivateUpload, destroyPrivate, readPrivate }