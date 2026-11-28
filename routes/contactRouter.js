// ─────────────────────────────────────────────────────────────────────────────
// Correo de DeepDev
//
// - POST /contact            → el brief del formulario de Contact.tsx llega al mail de DeepDev
// - sendVerificationEmail()  → lo usa authRouter: link de Firebase (Admin SDK) enviado por SMTP
//
// .env / Render:
//   EMAIL_FROM         cuenta que envía (ej: contact@deepdevstudio.com)
//   PASS_EMAIL         contraseña de aplicación de Gmail o clave SMTP de Brevo
//   CONTACT_TO         a dónde llegan los briefs (si falta o no es un email válido, a EMAIL_FROM)
//   SMTP_HOST          opcional (por defecto smtp.gmail.com; Brevo: smtp-relay.brevo.com)
//   SMTP_PORT          opcional (465 SSL · 587 STARTTLS)
//   SMTP_USER          opcional: usuario SMTP si no es EMAIL_FROM (Brevo usa un login propio)
//   FRONT_END          URL del front: a donde vuelve el usuario después de verificar
//   BEHIND_CLOUDFLARE  "true" solo si el back está detrás del proxy de Cloudflare
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const nodemailer = require("nodemailer")
const { rateLimit, ipKeyGenerator } = require("express-rate-limit")
const auth = require("../config/firebase")
const Audit = require("../models/AuditSchema")

const contactRouter = express.Router()
const esProduccion = process.env.NODE_ENV === "production"

/* ── Transporter (uno solo para toda la app) ─────────────────────────────── */
// trim(): un espacio de más en el .env ("smtp.gmail.com ") rompe la conexión.
// También saca comillas que envuelvan el valor: Render las guarda tal cual.
const env = (key) => String(process.env[key] || "").trim().replace(/^(["'])(.*)\1$/, "$2").trim()
const SMTP_PORT = Number(env("SMTP_PORT")) || 465
const EMAIL_FROM = env("EMAIL_FROM")

const transporter = nodemailer.createTransport({
    host: env("SMTP_HOST") || "smtp.gmail.com",
    port: SMTP_PORT,
    secure: SMTP_PORT === 465, // 465 = SSL directo · 587 = STARTTLS
    auth: {
        user: env("SMTP_USER") || EMAIL_FROM,
        pass: env("PASS_EMAIL"),
    },
    family: 4, // fuerza IPv4: en Render la ruta IPv6 a Gmail falla (ENETUNREACH)
    pool: true,
    maxConnections: 3,
    connectionTimeout: 15000,
    greetingTimeout: 10000,
    socketTimeout: 20000,
})

// Estado real del SMTP (lo usa el monitoreo del superadmin). Se verifica al
// arrancar y, como mucho, una vez cada 5 minutos cuando alguien lo consulta.
// Solo se guarda el código del error (EAUTH, ETIMEDOUT...), nunca credenciales.
const MAIL_CHECK_MS = 5 * 60 * 1000
const mailState = { ok: null, code: null, at: 0 }
async function checkMail(force = false) {
    if (!force && mailState.at && Date.now() - mailState.at < MAIL_CHECK_MS) return { ok: mailState.ok === true, code: mailState.code }
    try {
        await transporter.verify()
        Object.assign(mailState, { ok: true, code: null, at: Date.now() })
    } catch (err) {
        Object.assign(mailState, { ok: false, code: String(err?.code || "ERROR").slice(0, 20), at: Date.now() })
    }
    return { ok: mailState.ok === true, code: mailState.code }
}

if (process.env.NODE_ENV !== "test") {
    checkMail(true).then((st) => (st.ok
        ? console.log("✅ [mail] SMTP listo")
        : console.error("❌ [mail] SMTP verify falló:", st.code)))
}

// Nombre que ve quien recibe, al lado del asunto. La dirección tiene que ser
// la misma cuenta que se autentica en el SMTP: si no, Gmail la reescribe y
// los filtros la ven como suplantación (más chance de spam).
const SENDER_NAME = "DeepDev Studio"
const FROM = () => ({ name: SENDER_NAME, address: EMAIL_FROM })

/* ── Diseño de los mails (marca DeepDev) ─────────────────────────────────────
   Los clientes de correo no entienden CSS moderno: todo va en tablas y estilos
   en línea. Funnel Display y Geist cargan donde se puede (Apple Mail, iOS) y si
   no, caen a Arial. Sin cajas: líneas de 1px, rótulos numerados y aire.       */
const C = {
    navy: "#0A1421",
    deep: "#060C15",
    blue: "#4B92F4",
    sky: "#91BEF6",
    white: "#E7F3F7",
    muted: "#9AA8B6", // blanco al ~64% sobre navy
    faint: "#5C6977", // blanco al ~30% sobre navy
    line: "#1F2A38",  // blanco al ~14% sobre navy
}
const DISPLAY = "'Funnel Display', 'Geist', Arial, sans-serif"
const SANS = "'Geist', Arial, sans-serif"

const escapeHtml = (value) =>
    String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;")

// Rótulo de la marca: "01 / Texto" (número en azul, barra tenue)
const label = (num, text) =>
    `<p style="margin:0 0 20px;font-family:${SANS};font-size:14px;line-height:1.3;font-weight:500;color:${C.muted};">` +
    `<span style="color:${C.blue};">${num}</span>` +
    `<span style="color:${C.faint};padding:0 8px;">/</span>${escapeHtml(text)}</p>`

// Título grande: la última palabra va en azul
const title = (text) => {
    const words = escapeHtml(text).split(" ")
    const last = words.pop()
    return (
        `<h1 style="margin:0;font-family:${DISPLAY};font-size:44px;line-height:1;font-weight:500;letter-spacing:-1.8px;color:${C.white};">` +
        `${words.join(" ")} <span style="color:${C.blue};">${last}</span></h1>`
    )
}

const paragraph = (text, color = C.muted) =>
    `<p style="margin:0 0 16px;font-family:${SANS};font-size:16px;line-height:1.6;color:${color};">${text}</p>`

// Botón tipo línea: texto + flecha con una raya debajo (sin caja ni relleno)
const lineButton = (href, text) =>
    `<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>` +
    `<td style="border-bottom:2px solid ${C.white};padding:0 0 8px;">` +
    `<a href="${escapeHtml(href)}" target="_blank" style="font-family:${DISPLAY};font-size:20px;line-height:1.2;font-weight:500;letter-spacing:-0.3px;color:${C.white};text-decoration:none;">` +
    `${escapeHtml(text)}&nbsp;&nbsp;<span style="color:${C.blue};">&rarr;</span></a></td></tr></table>`

const rule = `<tr><td style="padding:0;"><div style="height:1px;line-height:1px;font-size:1px;background:${C.line};">&nbsp;</div></td></tr>`

const layout = ({ lang, docTitle, preheader, body, footNote }) => `<!doctype html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark">
<meta name="supported-color-schemes" content="dark">
<title>${escapeHtml(docTitle)}</title>
<link href="https://fonts.googleapis.com/css2?family=Funnel+Display:wght@500;600&family=Geist:wght@400;500&display=swap" rel="stylesheet">
<style>
  @media (max-width:620px){ .dd-pad{padding-left:24px!important;padding-right:24px!important} .dd-h1 h1{font-size:34px!important;letter-spacing:-1.2px!important} }
  a{color:${C.white}}
</style>
</head>
<body style="margin:0;padding:0;background:${C.deep};-webkit-text-size-adjust:100%;">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;color:${C.deep};">${escapeHtml(preheader)}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:${C.deep};">
<tr><td align="center" style="padding:32px 12px;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:600px;background:${C.navy};">
    <tr><td class="dd-pad" style="padding:36px 44px 28px;">
      <span style="font-family:${DISPLAY};font-size:20px;font-weight:600;letter-spacing:-0.7px;color:${C.white};">Deep<span style="color:${C.blue};">Dev</span></span>
    </td></tr>
    <tr><td class="dd-pad" style="padding:0 44px;">
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">${rule}</table>
    </td></tr>
    ${body}
    <tr><td class="dd-pad" style="padding:0 44px;">
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">${rule}</table>
    </td></tr>
    <tr><td class="dd-pad" style="padding:22px 44px 36px;">
      <p style="margin:0 0 6px;font-family:${SANS};font-size:13px;line-height:1.5;color:${C.faint};">${footNote}</p>
      <p style="margin:0;font-family:${SANS};font-size:13px;line-height:1.5;color:${C.faint};">DeepDev Studio · Buenos Aires · Madrid · Zürich · <a href="https://www.deepdev.com.ar" style="color:${C.muted};text-decoration:none;">deepdev.com.ar</a></p>
    </td></tr>
  </table>
</td></tr>
</table>
</body>
</html>`

/* ═════════════════════════════════════════════════════════════════════════════
   VERIFICACIÓN DE CUENTA (la usa authRouter)
   ═════════════════════════════════════════════════════════════════════════════ */
const MAIL_LANGS = ["es-AR", "es-ES", "de-CH", "en"]

// Solo idiomas conocidos; cualquier otro valor cae a uno de los cuatro
const pickLanguage = (value) => {
    if (typeof value !== "string") return "es-AR"
    if (MAIL_LANGS.includes(value)) return value
    const l = value.toLowerCase()
    if (l.startsWith("de")) return "de-CH"
    if (l === "es-es") return "es-ES"
    if (l.startsWith("es")) return "es-AR"
    return "en"
}

const VERIFY_TEXTS = {
    "es-AR": {
        subject: "Confirmá tu email — DeepDev",
        preheader: "Un clic y tu cuenta queda activa.",
        label: "Verificación de cuenta",
        title: "Confirmá tu email.",
        text: "Gracias por crear tu cuenta en DeepDev. Para activarla, confirmá que este email es tuyo.",
        button: "Confirmar mi email",
        fallback: "Si el botón no funciona, copiá y pegá este enlace en tu navegador:",
        after: "Cuando lo confirmes, ya vas a poder ingresar con tu email y tu contraseña.",
        foot: "Recibís este mail porque se creó una cuenta en deepdev.com.ar con esta dirección. Si no fuiste vos, ignoralo: la cuenta no se activa.",
    },
    "es-ES": {
        subject: "Confirma tu email — DeepDev",
        preheader: "Un clic y tu cuenta queda activa.",
        label: "Verificación de cuenta",
        title: "Confirma tu email.",
        text: "Gracias por crear tu cuenta en DeepDev. Para activarla, confirma que este email es tuyo.",
        button: "Confirmar mi email",
        fallback: "Si el botón no funciona, copia y pega este enlace en tu navegador:",
        after: "Cuando lo confirmes, ya podrás acceder con tu email y tu contraseña.",
        foot: "Recibes este email porque se ha creado una cuenta en deepdev.com.ar con esta dirección. Si no has sido tú, ignóralo: la cuenta no se activará.",
    },
    "de-CH": {
        subject: "Bestätigen Sie Ihre E-Mail — DeepDev",
        preheader: "Ein Klick und Ihr Konto ist aktiv.",
        label: "Kontobestätigung",
        title: "Bestätigen Sie Ihre E-Mail.",
        text: "Danke, dass Sie ein Konto bei DeepDev erstellt haben. Bitte bestätigen Sie, dass diese E-Mail-Adresse Ihnen gehört.",
        button: "E-Mail bestätigen",
        fallback: "Falls die Schaltfläche nicht funktioniert, kopieren Sie diesen Link in Ihren Browser:",
        after: "Nach der Bestätigung können Sie sich mit Ihrer E-Mail und Ihrem Passwort anmelden.",
        foot: "Sie erhalten diese E-Mail, weil mit dieser Adresse ein Konto auf deepdev.com.ar erstellt wurde. Falls Sie das nicht waren, ignorieren Sie sie einfach: Das Konto wird nicht aktiviert.",
    },
    en: {
        subject: "Confirm your email — DeepDev",
        preheader: "One click and your account is active.",
        label: "Account verification",
        title: "Confirm your email.",
        text: "Thanks for creating your DeepDev account. To activate it, please confirm this email address is yours.",
        button: "Confirm my email",
        fallback: "If the button doesn't work, copy and paste this link into your browser:",
        after: "Once confirmed, you can sign in with your email and password.",
        foot: "You're receiving this email because an account was created on deepdev.com.ar with this address. If it wasn't you, just ignore it: the account won't be activated.",
    },
}

function buildVerificationMail(link, lang) {
    const t = VERIFY_TEXTS[lang]
    const body = `
    <tr><td class="dd-pad dd-h1" style="padding:40px 44px 8px;">
      ${label("01", t.label)}
      ${title(t.title)}
    </td></tr>
    <tr><td class="dd-pad" style="padding:24px 44px 8px;">
      ${paragraph(escapeHtml(t.text))}
    </td></tr>
    <tr><td class="dd-pad" style="padding:12px 44px 32px;">
      ${lineButton(link, t.button)}
    </td></tr>
    <tr><td class="dd-pad" style="padding:0 44px 32px;">
      <p style="margin:0 0 8px;font-family:${SANS};font-size:13px;line-height:1.5;color:${C.faint};">${escapeHtml(t.fallback)}</p>
      <p style="margin:0 0 24px;font-family:${SANS};font-size:13px;line-height:1.5;word-break:break-all;"><a href="${escapeHtml(link)}" target="_blank" style="color:${C.sky};">${escapeHtml(link)}</a></p>
      ${paragraph(escapeHtml(t.after), C.muted)}
    </td></tr>`

    const text = [t.title, "", t.text, "", link, "", t.after, "", "DeepDev Studio · deepdev.com.ar"].join("\n")

    return {
        subject: t.subject,
        html: layout({ lang, docTitle: t.subject, preheader: t.preheader, body, footNote: escapeHtml(t.foot) }),
        text,
    }
}

/* ── Cooldown por destinatario ───────────────────────────────────────────────
   Máximo 1 mail por tipo (verificación / reset) por minuto para cada casilla.
   El rate limit por IP no alcanza: desde muchas IPs distintas se puede
   bombardear la casilla de una víctima usando nuestro SMTP. Se guarda en la
   colección de auditoría (sin modelos nuevos) y la reserva es atómica: 100
   pedidos en paralelo para el mismo email mandan un solo mail.            */
const MAIL_COOLDOWN_MS = 60 * 1000

async function claimMailSlot(type, email) {
    const event = `mail-cooldown-${type}`
    const now = new Date()
    try {
        // El documento existe siempre (fecha vieja la primera vez)
        await Audit.updateOne(
            { event, email },
            { $setOnInsert: { event, email, lastAttemptAt: new Date(0) } },
            { upsert: true }
        )
        // Solo uno de los pedidos simultáneos encuentra la fecha vencida y la actualiza
        const doc = await Audit.findOneAndUpdate(
            { event, email, lastAttemptAt: { $lte: new Date(now.getTime() - MAIL_COOLDOWN_MS) } },
            { $set: { lastAttemptAt: now } }
        )
        return !!doc
    } catch (error) {
        // Si la base no responde, no se manda (fail closed): mejor un mail menos que una casilla bombardeada
        console.error("❌ [mail] No se pudo reservar el envío:", error?.message)
        return false
    }
}

// Firebase limita cuántos links se generan por email en poco tiempo
// (RESET_PASSWORD_EXCEED_LIMIT llega como auth/internal-error: el código no alcanza, hay que leer el mensaje)
const isFirebaseLimit = (error) =>
    error?.code === "auth/too-many-requests" ||
    /TOO_MANY_ATTEMPTS_TRY_LATER|RESET_PASSWORD_EXCEED_LIMIT|EXCEED_LIMIT/.test(String(error?.message || ""))

// El link lo genera Firebase (Admin SDK). Si FRONT_END no está en "Dominios
// autorizados" de Firebase, se genera sin redirección para no dejar al usuario sin mail.
async function verificationLink(email) {
    const front = env("FRONT_END").replace(/\/$/, "")
    if (!front) return auth.generateEmailVerificationLink(email)
    try {
        return await auth.generateEmailVerificationLink(email, { url: `${front}/` })
    } catch (err) {
        const isDomain = err?.code === "auth/unauthorized-continue-uri" || err?.code === "auth/invalid-continue-uri"
        if (!isDomain) throw err
        console.warn(`⚠️ [mail] ${front} no está en "Dominios autorizados" de Firebase. Se envía sin redirección.`)
        return auth.generateEmailVerificationLink(email)
    }
}

/**
 * Envía el mail de verificación. Nunca corta el flujo de quien la llama.
 * @param {string} email     email ya normalizado
 * @param {string} language  idioma del front (es-AR, es-ES, de-CH, en)
 * Las rutas la llaman SIN await: el tiempo de respuesta no tiene que delatar nada.
 * @returns {Promise<{ sent: boolean, rateLimited: boolean, cooldown?: boolean }>}
 */
async function sendVerificationEmail(email, language) {
    try {
        if (!(await claimMailSlot("verify", email))) {
            return { sent: false, rateLimited: false, cooldown: true }
        }
        const link = await verificationLink(email)
        await transporter.sendMail({ from: FROM(), to: email, ...buildVerificationMail(link, pickLanguage(language)) })
        return { sent: true, rateLimited: false }
    } catch (error) {
        if (isFirebaseLimit(error)) {
            console.warn("⚠️ [mail] Verificación no reenviada: límite de Firebase (ya se mandó hace poco)")
            return { sent: false, rateLimited: true }
        }
        // Nunca loguear la contraseña SMTP: solo código y mensaje
        console.error("❌ [mail] Error enviando verificación:", error?.code, error?.responseCode, error?.message)
        return { sent: false, rateLimited: false }
    }
}

/* ═════════════════════════════════════════════════════════════════════════════
   RESTABLECER CONTRASEÑA (la usa authRouter)
   ═════════════════════════════════════════════════════════════════════════════ */
const RESET_TEXTS = {
    "es-AR": {
        subject: "Restablecé tu contraseña — DeepDev",
        preheader: "El enlace vence en una hora.",
        label: "Restablecer contraseña",
        title: "Elegí una contraseña nueva.",
        text: "Recibimos un pedido para restablecer la contraseña de tu cuenta. Tocá el botón para elegir una nueva. El enlace vence en una hora.",
        button: "Restablecer contraseña",
        fallback: "Si el botón no funciona, copiá y pegá este enlace en tu navegador:",
        after: "Si no fuiste vos, ignorá este mail: tu contraseña actual sigue funcionando y nadie puede cambiarla sin este enlace.",
        foot: "Recibís este mail porque se pidió restablecer la contraseña de tu cuenta en deepdev.com.ar.",
    },
    "es-ES": {
        subject: "Restablece tu contraseña — DeepDev",
        preheader: "El enlace caduca en una hora.",
        label: "Restablecer contraseña",
        title: "Elige una contraseña nueva.",
        text: "Hemos recibido una solicitud para restablecer la contraseña de tu cuenta. Pulsa el botón para elegir una nueva. El enlace caduca en una hora.",
        button: "Restablecer contraseña",
        fallback: "Si el botón no funciona, copia y pega este enlace en tu navegador:",
        after: "Si no has sido tú, ignora este email: tu contraseña actual sigue funcionando y nadie puede cambiarla sin este enlace.",
        foot: "Recibes este email porque se ha solicitado restablecer la contraseña de tu cuenta en deepdev.com.ar.",
    },
    "de-CH": {
        subject: "Passwort zurücksetzen — DeepDev",
        preheader: "Der Link ist eine Stunde gültig.",
        label: "Passwort zurücksetzen",
        title: "Wählen Sie ein neues Passwort.",
        text: "Wir haben eine Anfrage erhalten, das Passwort Ihres Kontos zurückzusetzen. Klicken Sie auf die Schaltfläche, um ein neues zu wählen. Der Link ist eine Stunde gültig.",
        button: "Passwort zurücksetzen",
        fallback: "Falls die Schaltfläche nicht funktioniert, kopieren Sie diesen Link in Ihren Browser:",
        after: "Falls Sie das nicht waren, ignorieren Sie diese E-Mail: Ihr aktuelles Passwort bleibt gültig und niemand kann es ohne diesen Link ändern.",
        foot: "Sie erhalten diese E-Mail, weil für Ihr Konto auf deepdev.com.ar das Zurücksetzen des Passworts angefordert wurde.",
    },
    en: {
        subject: "Reset your password — DeepDev",
        preheader: "The link expires in one hour.",
        label: "Reset password",
        title: "Choose a new password.",
        text: "We received a request to reset your account password. Click the button to choose a new one. The link expires in one hour.",
        button: "Reset password",
        fallback: "If the button doesn't work, copy and paste this link into your browser:",
        after: "If it wasn't you, ignore this email: your current password still works and nobody can change it without this link.",
        foot: "You're receiving this email because a password reset was requested for your account on deepdev.com.ar.",
    },
}

// Mismo diseño que la verificación, con sus propios textos
function buildActionMail(t, link, lang) {
    const body = `
    <tr><td class="dd-pad dd-h1" style="padding:40px 44px 8px;">
      ${label("01", t.label)}
      ${title(t.title)}
    </td></tr>
    <tr><td class="dd-pad" style="padding:24px 44px 8px;">
      ${paragraph(escapeHtml(t.text))}
    </td></tr>
    <tr><td class="dd-pad" style="padding:12px 44px 32px;">
      ${lineButton(link, t.button)}
    </td></tr>
    <tr><td class="dd-pad" style="padding:0 44px 32px;">
      <p style="margin:0 0 8px;font-family:${SANS};font-size:13px;line-height:1.5;color:${C.faint};">${escapeHtml(t.fallback)}</p>
      <p style="margin:0 0 24px;font-family:${SANS};font-size:13px;line-height:1.5;word-break:break-all;"><a href="${escapeHtml(link)}" target="_blank" style="color:${C.sky};">${escapeHtml(link)}</a></p>
      ${paragraph(escapeHtml(t.after), C.muted)}
    </td></tr>`

    const text = [t.title, "", t.text, "", link, "", t.after, "", "DeepDev Studio · deepdev.com.ar"].join("\n")

    return {
        subject: t.subject,
        html: layout({ lang, docTitle: t.subject, preheader: t.preheader, body, footNote: escapeHtml(t.foot) }),
        text,
    }
}

async function passwordResetLink(email) {
    const front = env("FRONT_END").replace(/\/$/, "")
    if (!front) return auth.generatePasswordResetLink(email)
    try {
        return await auth.generatePasswordResetLink(email, { url: `${front}/` })
    } catch (err) {
        const isDomain = err?.code === "auth/unauthorized-continue-uri" || err?.code === "auth/invalid-continue-uri"
        if (!isDomain) throw err
        console.warn(`⚠️ [mail] ${front} no está en "Dominios autorizados" de Firebase. Se envía sin redirección.`)
        return auth.generatePasswordResetLink(email)
    }
}

/**
 * Envía el mail para restablecer la contraseña. Lanza el error para que quien
 * la llama lo registre (al cliente siempre le llega una respuesta genérica).
 * Las rutas la llaman SIN await: el tiempo de respuesta no tiene que delatar nada.
 * @param {string} email     email ya normalizado
 * @param {string} language  idioma del front (es-AR, es-ES, de-CH, en)
 * @returns {Promise<{ sent: boolean, cooldown?: boolean }>}
 */
async function sendPasswordResetEmail(email, language) {
    if (!(await claimMailSlot("reset", email))) return { sent: false, cooldown: true }
    const lang = pickLanguage(language)
    const link = await passwordResetLink(email)
    await transporter.sendMail({ from: FROM(), to: email, ...buildActionMail(RESET_TEXTS[lang], link, lang) })
    return { sent: true }
}

/* ═════════════════════════════════════════════════════════════════════════════
   AVISO DE INGRESO DEL SUPERADMIN (lo usa authRouter en cada login de DeepDev)
   Si el ingreso no fue suyo, se entera al instante. Máximo 1 por minuto.
   ═════════════════════════════════════════════════════════════════════════════ */
const oneLine = (value, max) => String(value || "").replace(/[\u0000-\u001F\u007F]/g, " ").slice(0, max).trim()

async function sendSuperadminLoginAlert(email, { ip, userAgent, country } = {}) {
    if (!email) return { sent: false }
    if (!(await claimMailSlot("login-alert", email))) return { sent: false, cooldown: true }

    const when = new Intl.DateTimeFormat("es-ES", { dateStyle: "long", timeStyle: "short", timeZone: "Europe/Madrid" }).format(new Date())
    const rows = [
        ["Cuándo", `${when} (hora de Madrid)`],
        ["IP", oneLine(ip, 64) || "desconocida"],
        ["País", oneLine(country, 8) || "desconocido"],
        ["Navegador", oneLine(userAgent, 160) || "desconocido"],
    ]
    const body = `
    <tr><td class="dd-pad dd-h1" style="padding:40px 44px 8px;">
      ${label("01", "Seguridad")}
      ${title("Nuevo ingreso al panel superadmin")}
    </td></tr>
    <tr><td class="dd-pad" style="padding:24px 44px 8px;">
      ${rows.map(([k, v]) => paragraph(`<span style="color:${C.faint};">${escapeHtml(k)}:</span> ${escapeHtml(v)}`)).join("")}
    </td></tr>
    <tr><td class="dd-pad" style="padding:8px 44px 32px;">
      ${paragraph(escapeHtml("Si no fuiste vos: cambiá la contraseña y las dos claves con los scripts del servidor y revocá las sesiones con makeAdmin.js."), C.muted)}
    </td></tr>`
    const subject = "Nuevo ingreso al panel superadmin — DeepDev"
    const text = ["Nuevo ingreso al panel superadmin", "", ...rows.map(([k, v]) => `${k}: ${v}`), "", "Si no fuiste vos: cambiá la contraseña y las claves desde el servidor."].join("\n")

    await transporter.sendMail({
        from: FROM(),
        to: email,
        subject,
        html: layout({ lang: "es", docTitle: subject, preheader: "Ingreso a tu cuenta de DeepDev", body, footNote: escapeHtml("Aviso automático de seguridad.") }),
        text,
    })
    return { sent: true }
}

/* ═════════════════════════════════════════════════════════════════════════════
   POST /contact — brief del formulario
   ═════════════════════════════════════════════════════════════════════════════ */

// Mismos países que el front (Contact.tsx)
const COUNTRIES = {
    AR: "+54", ES: "+34", CH: "+41", DE: "+49", AT: "+43", FR: "+33", IT: "+39", PT: "+351",
    NL: "+31", BE: "+32", LU: "+352", LI: "+423", MC: "+377", AD: "+376", GB: "+44", IE: "+353",
    DK: "+45", SE: "+46", NO: "+47", FI: "+358", PL: "+48", CZ: "+420", GR: "+30",
}

// Rangos de presupuesto: el texto lo arma el servidor, no se confía en el del front
const BUDGETS = {
    "lt500": [null, 500],
    "500-1000": [500, 1000],
    "1000-2000": [1000, 2000],
    "2000-3000": [2000, 3000],
    "gt3000": [3000, null],
}

const LIMITS = { name: 60, lastName: 80, email: 254, phone: 30, message: 2000 }
const MIN_MESSAGE = 20

const EMAIL_RE = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[^\s@<>()[\]\\,;:"]{2,}$/

// Casilla que recibe los briefs. Si CONTACT_TO está mal cargado (un valor de
// otro proyecto, "...", comillas), Gmail rechaza el envío entero con 553:
// se avisa en el log una sola vez y se usa EMAIL_FROM.
let warnedInbox = false
const contactInbox = () => {
    const to = env("CONTACT_TO")
    if (to && EMAIL_RE.test(to)) return to
    if (to && !warnedInbox) {
        warnedInbox = true
        console.warn("⚠️ [contact] CONTACT_TO no es un email válido: los briefs van a EMAIL_FROM. Corregilo en el .env / Render.")
    }
    return EMAIL_FROM
}
const PHONE_RE = /^\+?[0-9()\-\s]{6,30}$/

// Solo strings: un objeto con $ne, un array o un número se descartan
const asString = (value) => (typeof value === "string" ? value : null)

// Sin caracteres de control (incluye \r \n: evita inyección de headers en el asunto)
const singleLine = (value) => value.replace(/[\u0000-\u001F\u007F]/g, " ").replace(/\s+/g, " ").trim()

// En el mensaje se permiten saltos de línea, nada más
const multiLine = (value) =>
    value.replace(/[\u0000-\u0009\u000B-\u001F\u007F]/g, "").replace(/\r\n?/g, "\n").trim()

const countryName = (code) => {
    try {
        return new Intl.DisplayNames(["es"], { type: "region" }).of(code) || code
    } catch {
        return code
    }
}

const budgetLabel = (range, currency) => {
    const [a, b] = BUDGETS[range]
    const n = (v) => new Intl.NumberFormat("es-AR", { maximumFractionDigits: 0 }).format(v)
    if (a === null) return `Hasta ${currency} ${n(b)}`
    if (b === null) return `Más de ${currency} ${n(a)}`
    return `${currency} ${n(a)} – ${n(b)}`
}

const LANG_NAMES = { "es-AR": "Español (Argentina)", "es-ES": "Español (España)", "de-CH": "Alemán (Suiza)", en: "Inglés" }

function validate(body) {
    const errors = []
    // Nombres sin < > " : van también en el "Responder a" del mail
    const name = singleLine(asString(body.name) ?? "").replace(/[<>"]/g, "")
    const lastName = singleLine(asString(body.lastName) ?? "").replace(/[<>"]/g, "")
    const email = singleLine(asString(body.email) ?? "").toLowerCase()
    const country = singleLine(asString(body.country) ?? "").toUpperCase()
    const phone = singleLine(asString(body.phone) ?? "")
    const message = multiLine(asString(body.message) ?? "")
    const range = asString(body.budget && typeof body.budget === "object" ? body.budget.range : null)

    if (name.length < 2 || name.length > LIMITS.name) errors.push("name")
    if (lastName.length < 2 || lastName.length > LIMITS.lastName) errors.push("lastName")
    if (email.length > LIMITS.email || !EMAIL_RE.test(email)) errors.push("email")
    if (!Object.prototype.hasOwnProperty.call(COUNTRIES, country)) errors.push("country")
    const digits = phone.replace(/\D/g, "")
    if (!PHONE_RE.test(phone) || digits.length < 6 || digits.length > 18) errors.push("phone")
    if (!range || !Object.prototype.hasOwnProperty.call(BUDGETS, range)) errors.push("budget")
    if (message.length < MIN_MESSAGE || message.length > LIMITS.message) errors.push("message")

    // La moneda la decide el país, igual que en el front: Argentina en USD, Europa en EUR
    const currency = country === "AR" ? "USD" : "EUR"
    return {
        errors,
        data: {
            name,
            lastName,
            email,
            country,
            countryName: errors.includes("country") ? "" : countryName(country),
            phone,
            budget: errors.includes("budget") ? "" : budgetLabel(range, currency),
            message,
            language: pickLanguage(body.language),
        },
    }
}

function buildContactMail(d) {
    const acceptedAt = new Intl.DateTimeFormat("es-AR", {
        dateStyle: "short",
        timeStyle: "short",
        timeZone: "America/Argentina/Buenos_Aires",
    }).format(new Date())

    const full = `${d.name} ${d.lastName}`
    const phoneHref = `tel:${d.phone.replace(/[^\d+]/g, "")}`

    const row = (num, key, value) => `
      <tr><td style="padding:14px 0;border-top:1px solid ${C.line};">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
          <td width="150" valign="top" style="font-family:${SANS};font-size:13px;line-height:1.5;font-weight:500;color:${C.muted};">
            <span style="color:${C.blue};">${num}</span>&nbsp;&nbsp;${key}
          </td>
          <td valign="top" style="font-family:${DISPLAY};font-size:17px;line-height:1.4;font-weight:500;letter-spacing:-0.2px;color:${C.white};">${value}</td>
        </tr></table>
      </td></tr>`

    const body = `
    <tr><td class="dd-pad dd-h1" style="padding:40px 44px 8px;">
      ${label("01", "Nuevo brief · web")}
      ${title(`Brief de ${full}`)}
    </td></tr>
    <tr><td class="dd-pad" style="padding:28px 44px 8px;">
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
        ${row("01", "Nombre", escapeHtml(full))}
        ${row("02", "Email", `<a href="mailto:${escapeHtml(d.email)}" style="color:${C.white};text-decoration:none;border-bottom:1px solid ${C.blue};">${escapeHtml(d.email)}</a>`)}
        ${row("03", "País", escapeHtml(d.countryName))}
        ${row("04", "Teléfono", `<a href="${escapeHtml(phoneHref)}" style="color:${C.white};text-decoration:none;">${escapeHtml(d.phone)}</a>`)}
        ${row("05", "Presupuesto", `<span style="color:${C.blue};">${escapeHtml(d.budget)}</span>`)}
        ${row("06", "Idioma", escapeHtml(LANG_NAMES[d.language]))}
        ${row("07", "Términos", `Aceptados el ${escapeHtml(acceptedAt)}`)}
      </table>
    </td></tr>
    <tr><td class="dd-pad" style="padding:28px 44px 36px;">
      ${label("08", "Mensaje")}
      <p style="margin:0;padding:0 0 0 18px;border-left:1px solid ${C.blue};font-family:${SANS};font-size:16px;line-height:1.65;color:${C.white};">${escapeHtml(d.message).replace(/\n/g, "<br>")}</p>
    </td></tr>
    <tr><td class="dd-pad" style="padding:0 44px 36px;">
      ${lineButton(`mailto:${d.email}`, `Responder a ${d.name}`)}
    </td></tr>`

    // El asunto va en una sola línea y sin HTML
    const subject = `Nuevo brief: ${singleLine(full)} · ${d.countryName} · ${d.budget}`

    const text = [
        "NUEVO BRIEF · WEB DEEPDEV",
        `Nombre: ${full}`,
        `Email: ${d.email}`,
        `País: ${d.countryName}`,
        `Teléfono: ${d.phone}`,
        `Presupuesto: ${d.budget}`,
        `Idioma: ${LANG_NAMES[d.language]}`,
        `Términos y privacidad: aceptados el ${acceptedAt}`,
        "",
        "Mensaje:",
        d.message,
    ].join("\n")

    return {
        subject,
        html: layout({
            lang: "es-AR",
            docTitle: subject,
            preheader: d.message.slice(0, 120),
            body,
            footNote: `Respondé este mail para contestarle directamente a ${escapeHtml(d.name)}.`,
        }),
        text,
    }
}

/* ── Rate limit: 5 briefs cada 15 minutos por IP ─────────────────────────── */
const RATE_WINDOW_MIN = 15
// cf-connecting-ip solo se cree si el back está detrás de Cloudflare: si no,
// cualquiera manda ese header inventado en cada pedido y esquiva el límite.
// req.ip ya trae la IP real detrás de Render gracias a trust proxy.
const TRUST_CF = env("BEHIND_CLOUDFLARE") === "true"
const clientIp = (req) => String((TRUST_CF && req.headers["cf-connecting-ip"]) || req.ip || "")

const contactLimiter = rateLimit({
    windowMs: RATE_WINDOW_MIN * 60 * 1000,
    limit: 5,
    standardHeaders: true,
    legacyHeaders: false,
    // IP real detrás de Cloudflare; ipKeyGenerator agrupa IPv6 por subred (v8+)
    keyGenerator: (req) => (typeof ipKeyGenerator === "function" ? ipKeyGenerator(clientIp(req)) : clientIp(req)),
    handler: (req, res) => {
        res.status(429).json({ code: "RATE_LIMIT", retryAfterMinutes: RATE_WINDOW_MIN })
    },
})

contactRouter.post("/contact", contactLimiter, async (req, res) => {
    const body = req.body && typeof req.body === "object" && !Array.isArray(req.body) ? req.body : {}

    // Trampa para bots: si llega un campo oculto completo, se responde "ok" sin mandar nada
    const honey = asString(body.company) || asString(body.website)
    if (honey && honey.trim() !== "") return res.status(201).json({ ok: true })

    // Aceptación obligatoria: tiene que llegar exactamente true
    if (body.acceptedTerms !== true) {
        return res.status(400).json({ code: "TERMS_REQUIRED" })
    }

    const { errors, data } = validate(body)
    if (errors.length) {
        return res.status(400).json({ code: "VALIDATION", fields: errors })
    }

    try {
        const mail = buildContactMail(data)
        await transporter.sendMail({
            from: FROM(),
            to: { name: SENDER_NAME, address: contactInbox() },
            // Responder el mail le contesta al cliente, sin que figure como remitente
            replyTo: { name: `${data.name} ${data.lastName}`, address: data.email },
            ...mail,
        })
        console.log(`✅ [contact] Brief recibido (${data.country})`)
        return res.status(201).json({ ok: true })
    } catch (error) {
        console.error("❌ [contact] SMTP error:", error?.code, error?.responseCode, esProduccion ? "" : error?.message)
        return res.status(502).json({ code: "MAIL_FAILED" })
    }
})

module.exports = contactRouter
// Se cuelga del router (que sigue siendo una función) para que app.use() lo acepte
module.exports.sendVerificationEmail = sendVerificationEmail
module.exports.sendPasswordResetEmail = sendPasswordResetEmail
module.exports.sendSuperadminLoginAlert = sendSuperadminLoginAlert
module.exports.checkMail = checkMail
module.exports.isFirebaseLimit = isFirebaseLimit
module.exports.pickLanguage = pickLanguage