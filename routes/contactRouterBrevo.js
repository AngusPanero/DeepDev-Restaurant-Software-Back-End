// ─────────────────────────────────────────────────────────────────────────────
// Correo de DeepDev — versión Brevo (API HTTP, puerto 443)
//
// Mismos endpoints y exports que contactRouter.js, pero sin SMTP: manda por la
// API transaccional de Brevo. Sirve en Render gratis, que bloquea los puertos
// SMTP (25, 465, 587) y daba ETIMEDOUT.
//
// - POST /contact            → el brief del formulario de Contact.tsx llega al mail de DeepDev
// - sendVerificationEmail()  → lo usa authRouter: link de Firebase (Admin SDK)
// - sendPasswordResetEmail() → lo usa authRouter: link de Firebase (Admin SDK)
// - sendOnboardingEmail()    → lo usa onboardingRouter: avisos del inicio de proyecto
// - sendOnboardingAdminEmail() → lo usa onboardingRouter: aviso a DeepDev cuando el cliente envía
//
// .env / Render:
//   BREVO_API_KEY      clave de API de Brevo (xkeysib-…). Solo en el back, nunca en VITE_*
//   EMAIL_FROM         remitente verificado en Brevo (contact@deepdevstudio.com)
//   CONTACT_TO         a dónde llegan los briefs y los avisos de onboarding (si falta, a EMAIL_FROM)
//   ONBOARDING_FROM    opcional: remitente de los avisos de onboarding (ej. avisos@deepdevstudio.com)
//   FRONT_END          URL del front: a donde vuelve el usuario después de verificar
//   BEHIND_CLOUDFLARE  "true" solo si el back está detrás del proxy de Cloudflare
// ─────────────────────────────────────────────────────────────────────────────
const express = require("express")
const axios = require("axios")
const { rateLimit, ipKeyGenerator } = require("express-rate-limit")
const auth = require("../config/firebase")
// Versiones legales vigentes (TODO (Angus): confirmá la ruta del modelo)
const { outdatedLegal, currentLegalVersions } = require("../models/LegalConsentSchema")

const contactRouter = express.Router()
const esProduccion = process.env.NODE_ENV === "production"

/* ── Envío por la API de Brevo ──────────────────────────────────────────── */
// trim(): un espacio de más en el .env rompe el valor.
// También saca comillas que envuelvan el valor: Render las guarda tal cual.
const env = (key) => String(process.env[key] || "").trim().replace(/^(["'])(.*)\1$/, "$2").trim()
const EMAIL_FROM = env("EMAIL_FROM")
const BREVO_API_KEY = env("BREVO_API_KEY")
const BREVO_URL = "https://api.brevo.com/v3"
const brevoHeaders = () => ({ "api-key": BREVO_API_KEY, "content-type": "application/json", accept: "application/json" })

// "x@y.com" o { name, address } → formato de la API de Brevo
const toBrevo = (value) =>
    typeof value === "string" ? { email: value } : { email: value.address, ...(value.name ? { name: value.name } : {}) }

// sendMail({ from, to, replyTo, subject, html, text }) → POST /smtp/email de Brevo
async function sendMail({ from, to, replyTo, subject, html, text }) {
    if (!BREVO_API_KEY) {
        const err = new Error("BREVO_API_KEY no configurada")
        err.code = "BREVO_NO_KEY"
        throw err
    }
    try {
        await axios.post(
            `${BREVO_URL}/smtp/email`,
            {
                sender: toBrevo(from),
                to: [toBrevo(to)],
                ...(replyTo ? { replyTo: toBrevo(replyTo) } : {}),
                subject,
                htmlContent: html,
                textContent: text,
            },
            { headers: brevoHeaders(), timeout: 15000 }
        )
    } catch (error) {
        // Nunca loguear la API key: solo status y mensaje de Brevo
        const err = new Error(error?.response?.data?.message || error?.message || "Brevo API error")
        err.code = error?.response?.data?.code || error?.code || "BREVO_ERROR"
        err.responseCode = error?.response?.status
        throw err
    }
}

// Se verifica una sola vez al arrancar: si falla, se ve en los logs de inicio
if (process.env.NODE_ENV !== "test") {
    if (!BREVO_API_KEY) {
        console.error("❌ [mail] Falta BREVO_API_KEY: no se van a poder mandar mails")
    } else {
        axios
            .get(`${BREVO_URL}/account`, { headers: brevoHeaders(), timeout: 15000 })
            .then(() => console.log("✅ [mail] Brevo API lista"))
            .catch((err) => console.error("❌ [mail] Brevo API falló:", err?.response?.status, err?.response?.data?.message || err?.code))
    }
}

// Nombre que ve quien recibe, al lado del asunto. La dirección tiene que ser
// un remitente del dominio autenticado en Brevo (DKIM): si no, los filtros la
// ven como suplantación (más chance de spam) o Brevo la rechaza.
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

// Firebase limita cuántos links se generan por email en poco tiempo
const isFirebaseLimit = (error) =>
    error?.code === "auth/too-many-requests" ||
    String(error?.message || "").includes("TOO_MANY_ATTEMPTS_TRY_LATER")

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
 * @returns {Promise<{ sent: boolean, rateLimited: boolean }>}
 */
async function sendVerificationEmail(email, language) {
    try {
        const link = await verificationLink(email)
        await sendMail({ from: FROM(), to: email, ...buildVerificationMail(link, pickLanguage(language)) })
        return { sent: true, rateLimited: false }
    } catch (error) {
        if (isFirebaseLimit(error)) {
            console.warn("⚠️ [mail] Verificación no reenviada: límite de Firebase (ya se mandó hace poco)")
            return { sent: false, rateLimited: true }
        }
        // Nunca loguear la API key: solo código y mensaje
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
 * Envía el mail para restablecer la contraseña. Lanza el error para que la ruta
 * decida qué responder (siempre una respuesta genérica al cliente).
 * @param {string} email     email ya normalizado
 * @param {string} language  idioma del front (es-AR, es-ES, de-CH, en)
 */
async function sendPasswordResetEmail(email, language) {
    const lang = pickLanguage(language)
    const link = await passwordResetLink(email)
    await sendMail({ from: FROM(), to: email, ...buildActionMail(RESET_TEXTS[lang], link, lang) })
}

/* ═════════════════════════════════════════════════════════════════════════════
   INICIO DE PROYECTO (la usa onboardingRouter)
   - welcome    → alta de cuenta nueva: link de verificación de Firebase
   - newProject → la cuenta ya existía: se le sumó un proyecto
   - accepted / rejected → respuesta de DeepDev a una entrega
   - message    → mensaje nuevo de DeepDev
   - stage      → el proyecto cambió de estado
   ═════════════════════════════════════════════════════════════════════════════ */
const ONBOARDING_TEXTS = {
    "es-AR": {
        stages: { deposit: "Espera de seña", development: "En desarrollo", final: "Espera de pago final", done: "Finalizado" },
        reasons: { budget: "No está dentro de lo presupuestado", design: "Modifica el diseño ya aprobado", scope: "Excede el alcance acordado", incomplete: "Falta información para avanzar", other: "Otro motivo" },
        reasonLabel: "Motivo",
        messageLabel: "Mensaje de DeepDev Studio",
        open: "Abrir mi panel",
        fallback: "Si el botón no funciona, copiá y pegá este enlace en tu navegador:",
        foot: "Recibís este mail porque tenés un proyecto activo con DeepDev Studio.",
        welcome: {
            subject: "Tu proyecto con DeepDev Studio: verificá tu cuenta",
            preheader: "Verificá tu email y empezá a cargar la documentación.",
            label: "Inicio de proyecto",
            title: "Bienvenido a bordo.",
            p: ["Creamos tu cuenta para el proyecto «{project}».", "Verificá tu email con el botón y después ingresá con la contraseña que te pasamos. En tu panel vas a encontrar todo lo que necesitamos para empezar.", "Te recomendamos cambiarla desde «¿Olvidaste tu contraseña?» la primera vez que entres."],
            button: "Verificar mi email",
        },
        newProject: { subject: "Tenés un proyecto nuevo en DeepDev Studio", preheader: "Ya podés enviarnos la documentación.", label: "Inicio de proyecto", title: "Proyecto nuevo.", p: ["Sumamos el proyecto «{project}» a tu cuenta. Entrá a tu panel para enviarnos la documentación."] },
        accepted: { subject: "DeepDev Studio aprobó tu entrega", preheader: "Tu entrega quedó aprobada.", label: "Revisión", title: "Entrega aceptada.", p: ["Revisamos la información de «{project}» y quedó aprobada."] },
        rejected: { subject: "Tu entrega necesita cambios", preheader: "Revisá el motivo en tu panel.", label: "Revisión", title: "Entrega rechazada.", p: ["Revisamos la información de «{project}» y no la pudimos aprobar."] },
        message: { subject: "Tenés un mensaje nuevo de DeepDev Studio", preheader: "Te escribimos sobre tu proyecto.", label: "Mensaje", title: "Mensaje nuevo.", p: ["Sobre el proyecto «{project}»:"] },
        stage: { subject: "Tu proyecto cambió de estado", preheader: "{stage}", label: "Estado del proyecto", title: "{stage}.", p: ["El proyecto «{project}» pasó a: {stage}."] },
    },
    "es-ES": {
        stages: { deposit: "Pendiente de anticipo", development: "En desarrollo", final: "Pendiente de pago final", done: "Finalizado" },
        reasons: { budget: "No está dentro de lo presupuestado", design: "Modifica el diseño ya aprobado", scope: "Excede el alcance acordado", incomplete: "Falta información para avanzar", other: "Otro motivo" },
        reasonLabel: "Motivo",
        messageLabel: "Mensaje de DeepDev Studio",
        open: "Abrir mi panel",
        fallback: "Si el botón no funciona, copia y pega este enlace en tu navegador:",
        foot: "Recibes este email porque tienes un proyecto activo con DeepDev Studio.",
        welcome: {
            subject: "Tu proyecto con DeepDev Studio: verifica tu cuenta",
            preheader: "Verifica tu email y empieza a cargar la documentación.",
            label: "Inicio de proyecto",
            title: "Bienvenido a bordo.",
            p: ["Hemos creado tu cuenta para el proyecto «{project}».", "Verifica tu email con el botón y después accede con la contraseña que te hemos facilitado. En tu panel encontrarás todo lo que necesitamos para empezar.", "Te recomendamos cambiarla desde «¿Olvidaste tu contraseña?» la primera vez que accedas."],
            button: "Verificar mi email",
        },
        newProject: { subject: "Tienes un proyecto nuevo en DeepDev Studio", preheader: "Ya puedes enviarnos la documentación.", label: "Inicio de proyecto", title: "Proyecto nuevo.", p: ["Hemos añadido el proyecto «{project}» a tu cuenta. Entra en tu panel para enviarnos la documentación."] },
        accepted: { subject: "DeepDev Studio ha aprobado tu entrega", preheader: "Tu entrega está aprobada.", label: "Revisión", title: "Entrega aceptada.", p: ["Hemos revisado la información de «{project}» y está aprobada."] },
        rejected: { subject: "Tu entrega necesita cambios", preheader: "Revisa el motivo en tu panel.", label: "Revisión", title: "Entrega rechazada.", p: ["Hemos revisado la información de «{project}» y no hemos podido aprobarla."] },
        message: { subject: "Tienes un mensaje nuevo de DeepDev Studio", preheader: "Te escribimos sobre tu proyecto.", label: "Mensaje", title: "Mensaje nuevo.", p: ["Sobre el proyecto «{project}»:"] },
        stage: { subject: "Tu proyecto ha cambiado de estado", preheader: "{stage}", label: "Estado del proyecto", title: "{stage}.", p: ["El proyecto «{project}» ha pasado a: {stage}."] },
    },
    "de-CH": {
        stages: { deposit: "Anzahlung ausstehend", development: "In Entwicklung", final: "Schlusszahlung ausstehend", done: "Abgeschlossen" },
        reasons: { budget: "Nicht im vereinbarten Budget enthalten", design: "Ändert das bereits freigegebene Design", scope: "Geht über den vereinbarten Umfang hinaus", incomplete: "Es fehlen Informationen", other: "Anderer Grund" },
        reasonLabel: "Grund",
        messageLabel: "Nachricht von DeepDev Studio",
        open: "Mein Dashboard öffnen",
        fallback: "Falls die Schaltfläche nicht funktioniert, kopieren Sie diesen Link in Ihren Browser:",
        foot: "Sie erhalten diese E-Mail, weil Sie ein aktives Projekt mit DeepDev Studio haben.",
        welcome: {
            subject: "Ihr Projekt mit DeepDev Studio: Bitte bestätigen Sie Ihr Konto",
            preheader: "Bestätigen Sie Ihre E-Mail und senden Sie uns die Unterlagen.",
            label: "Projektstart",
            title: "Willkommen an Bord.",
            p: ["Wir haben Ihr Konto für das Projekt «{project}» erstellt.", "Bestätigen Sie Ihre E-Mail-Adresse über die Schaltfläche und melden Sie sich danach mit dem Passwort an, das wir Ihnen mitgeteilt haben. In Ihrem Dashboard finden Sie alles, was wir für den Start brauchen.", "Wir empfehlen, das Passwort bei der ersten Anmeldung über «Passwort vergessen?» zu ändern."],
            button: "E-Mail bestätigen",
        },
        newProject: { subject: "Neues Projekt bei DeepDev Studio", preheader: "Sie können uns jetzt die Unterlagen senden.", label: "Projektstart", title: "Neues Projekt.", p: ["Wir haben das Projekt «{project}» zu Ihrem Konto hinzugefügt. Senden Sie uns die Unterlagen über Ihr Dashboard."] },
        accepted: { subject: "DeepDev Studio hat Ihre Unterlagen freigegeben", preheader: "Ihre Unterlagen sind freigegeben.", label: "Prüfung", title: "Unterlagen freigegeben.", p: ["Wir haben die Angaben zu «{project}» geprüft und freigegeben."] },
        rejected: { subject: "Ihre Unterlagen brauchen Anpassungen", preheader: "Den Grund finden Sie in Ihrem Dashboard.", label: "Prüfung", title: "Unterlagen abgelehnt.", p: ["Wir haben die Angaben zu «{project}» geprüft und konnten sie nicht freigeben."] },
        message: { subject: "Neue Nachricht von DeepDev Studio", preheader: "Wir haben Ihnen zu Ihrem Projekt geschrieben.", label: "Nachricht", title: "Neue Nachricht.", p: ["Zum Projekt «{project}»:"] },
        stage: { subject: "Der Status Ihres Projekts hat sich geändert", preheader: "{stage}", label: "Projektstatus", title: "{stage}.", p: ["Das Projekt «{project}» ist jetzt: {stage}."] },
    },
    en: {
        stages: { deposit: "Awaiting deposit", development: "In development", final: "Awaiting final payment", done: "Completed" },
        reasons: { budget: "Not included in the agreed budget", design: "Changes the design you already approved", scope: "Goes beyond the agreed scope", incomplete: "Information is missing", other: "Other reason" },
        reasonLabel: "Reason",
        messageLabel: "Message from DeepDev Studio",
        open: "Open my dashboard",
        fallback: "If the button doesn't work, copy and paste this link into your browser:",
        foot: "You're receiving this email because you have an active project with DeepDev Studio.",
        welcome: {
            subject: "Your project with DeepDev Studio: verify your account",
            preheader: "Verify your email and start sending us the documentation.",
            label: "Project kickoff",
            title: "Welcome aboard.",
            p: ["We've created your account for the project “{project}”.", "Verify your email with the button, then sign in with the password we gave you. Your dashboard has everything we need to get started.", "We recommend changing it via “Forgot your password?” the first time you sign in."],
            button: "Verify my email",
        },
        newProject: { subject: "You have a new project at DeepDev Studio", preheader: "You can now send us the documentation.", label: "Project kickoff", title: "New project.", p: ["We've added the project “{project}” to your account. Open your dashboard to send us the documentation."] },
        accepted: { subject: "DeepDev Studio approved your submission", preheader: "Your submission is approved.", label: "Review", title: "Submission approved.", p: ["We reviewed the information for “{project}” and it's approved."] },
        rejected: { subject: "Your submission needs changes", preheader: "Check the reason in your dashboard.", label: "Review", title: "Submission rejected.", p: ["We reviewed the information for “{project}” and couldn't approve it."] },
        message: { subject: "You have a new message from DeepDev Studio", preheader: "We wrote to you about your project.", label: "Message", title: "New message.", p: ["About the project “{project}”:"] },
        stage: { subject: "Your project status changed", preheader: "{stage}", label: "Project status", title: "{stage}.", p: ["The project “{project}” is now: {stage}."] },
    },
}
const ONBOARDING_KINDS = ["welcome", "newProject", "accepted", "rejected", "message", "stage"]

// Reemplaza {clave} por su valor (sin escapar: se escapa al armar el HTML)
const fillVars = (tpl, vars) => String(tpl).replace(/\{(\w+)\}/g, (_, k) => vars[k] ?? "")

const dashboardUrl = () => `${env("FRONT_END").replace(/\/$/, "") || "https://www.deepdev.com.ar"}/dashboard`

function buildOnboardingMail(kind, d, link, lang) {
    const t = ONBOARDING_TEXTS[lang]
    const k = t[kind]
    // El nombre del proyecto lo carga el admin: en una sola línea para el asunto
    const vars = { project: singleLine(d.projectName || ""), stage: t.stages[d.stage] || "" }
    const reasonText = d.reason ? t.reasons[d.reason] || "" : ""
    const buttonText = kind === "welcome" ? k.button : t.open

    const reasonRow = reasonText
        ? `<p style="margin:8px 0 16px;font-family:${SANS};font-size:15px;line-height:1.5;color:${C.muted};">` +
          `<span style="color:${C.faint};">${escapeHtml(t.reasonLabel)}</span>&nbsp;&nbsp;<span style="color:${C.white};">${escapeHtml(reasonText)}</span></p>`
        : ""
    const messageBlock = d.message
        ? `${label("02", t.messageLabel)}<p style="margin:0 0 8px;padding:0 0 0 18px;border-left:1px solid ${C.blue};font-family:${SANS};font-size:16px;line-height:1.65;color:${C.white};">${escapeHtml(d.message).replace(/\n/g, "<br>")}</p>`
        : ""

    const body = `
    <tr><td class="dd-pad dd-h1" style="padding:40px 44px 8px;">
      ${label("01", k.label)}
      ${title(fillVars(k.title, vars))}
    </td></tr>
    <tr><td class="dd-pad" style="padding:24px 44px 8px;">
      ${k.p.map((p) => paragraph(escapeHtml(fillVars(p, vars)))).join("")}
      ${reasonRow}
    </td></tr>
    ${messageBlock ? `<tr><td class="dd-pad" style="padding:12px 44px 16px;">${messageBlock}</td></tr>` : ""}
    <tr><td class="dd-pad" style="padding:16px 44px 32px;">
      ${lineButton(link, buttonText)}
    </td></tr>
    <tr><td class="dd-pad" style="padding:0 44px 32px;">
      <p style="margin:0 0 8px;font-family:${SANS};font-size:13px;line-height:1.5;color:${C.faint};">${escapeHtml(t.fallback)}</p>
      <p style="margin:0;font-family:${SANS};font-size:13px;line-height:1.5;word-break:break-all;"><a href="${escapeHtml(link)}" target="_blank" style="color:${C.sky};">${escapeHtml(link)}</a></p>
    </td></tr>`

    const subject = singleLine(fillVars(k.subject, vars))
    const text = [
        fillVars(k.title, vars),
        "",
        ...k.p.map((p) => fillVars(p, vars)),
        ...(reasonText ? ["", `${t.reasonLabel}: ${reasonText}`] : []),
        ...(d.message ? ["", `${t.messageLabel}:`, d.message] : []),
        "",
        link,
        "",
        "DeepDev Studio · deepdev.com.ar",
    ].join("\n")

    return {
        subject,
        html: layout({ lang, docTitle: subject, preheader: fillVars(k.preheader, vars), body, footNote: escapeHtml(t.foot) }),
        text,
    }
}

/**
 * Mail del inicio de proyecto. Nunca lanza: devuelve si salió o no, para que
 * la acción del panel no falle por un problema de correo.
 * @param {"welcome"|"newProject"|"accepted"|"rejected"|"message"|"stage"} kind
 * @param {{ to: string, language?: string, projectName: string, stage?: string, reason?: string|null, message?: string }} data
 * @returns {Promise<{ sent: boolean, rateLimited: boolean }>}
 */
async function sendOnboardingEmail(kind, data) {
    if (!ONBOARDING_KINDS.includes(kind) || !data || typeof data.to !== "string" || !EMAIL_RE.test(data.to)) {
        console.error("❌ [mail] Onboarding: datos inválidos para", kind)
        return { sent: false, rateLimited: false }
    }
    try {
        const lang = pickLanguage(data.language)
        // Alta nueva: el link lo genera Firebase (misma función que la verificación normal)
        const link = kind === "welcome" ? await verificationLink(data.to) : dashboardUrl()
        await sendMail({ from: FROM(), to: data.to, ...buildOnboardingMail(kind, data, link, lang) })
        return { sent: true, rateLimited: false }
    } catch (error) {
        if (isFirebaseLimit(error)) {
            console.warn("⚠️ [mail] Onboarding: límite de Firebase al generar el link")
            return { sent: false, rateLimited: true }
        }
        // Nunca loguear la API key: solo código y mensaje
        console.error("❌ [mail] Error enviando mail de onboarding:", kind, error?.code, error?.responseCode, esProduccion ? "" : error?.message)
        return { sent: false, rateLimited: false }
    }
}

/* ═════════════════════════════════════════════════════════════════════════════
   AVISO A DEEPDEV: el cliente envió o modificó su documentación
   - Llega a la casilla de contacto (CONTACT_TO, o EMAIL_FROM si falta).
   - El nombre del remitente es el del proyecto ("Wallace Restaurante · Onboarding")
     y "Responder" le contesta directo al cliente.
   - Si ONBOARDING_FROM está configurado (ej. avisos@deepdevstudio.com), sale desde
     esa dirección: así tu correo no lo muestra como "Yo" por ser tu propia casilla.
   ═════════════════════════════════════════════════════════════════════════════ */
const FIELD_LABELS_ES = {
    tradeName: "Nombre comercial", legalName: "Razón social", taxId: "CUIT / NIF", description: "Rubro y descripción",
    address: "Dirección", hours: "Horarios", phones: "Teléfonos y WhatsApp", email: "Correo de contacto", socials: "Redes sociales",
    refLikes: "Sitios que le gustan", refDislike: "Sitio que no le gusta", logoLink: "Logotipo", brandAssets: "Tipografías y manual",
    tone: "Tono de comunicación", paletteId: "Paleta de colores", customPalette: "Paleta propia", siteSections: "Secciones del sitio",
    mainAction: "Acción principal", mainActionOther: "Otra acción", languages: "Idiomas", translations: "Traducciones", forms: "Formularios",
    textsMode: "Textos", textsLink: "Textos definitivos", mediaLink: "Fotos y videos", mediaLater: "Fotos más adelante",
    extraInfo: "Información adicional", ecommerce: "E-commerce", productsLink: "Listado de productos", productLoad: "Carga del catálogo",
    integrations: "Integraciones", integrationNotes: "Datos de integraciones", existingSite: "Sitio o dominio existente",
    domainProvider: "Proveedor del dominio", hosting: "Hosting", corporateEmail: "Correos corporativos", accessNotes: "Accesos",
    country: "País de operación", legalNotes: "Observaciones legales", approverName: "Responsable de aprobaciones", approverContact: "Contacto del responsable",
}

// Nombre visible del remitente: una línea, sin caracteres que rompan el header
const senderName = (value) => singleLine(String(value || "")).replace(/[<>"\\,;:@]/g, "").slice(0, 70) || "Cliente"

const adminUrl = () => `${env("FRONT_END").replace(/\/$/, "") || "https://www.deepdev.com.ar"}/admin`

/**
 * Avisa a DeepDev que un cliente envió documentación. Nunca lanza.
 * @param {{ projectName: string, clientName: string, clientEmail: string, submissionNumber: number, changed: string[], isFirst: boolean }} d
 * @returns {Promise<{ sent: boolean }>}
 */
async function sendOnboardingAdminEmail(d) {
    try {
        const project = singleLine(d.projectName || "")
        const client = singleLine(d.clientName || "")
        const changed = Array.isArray(d.changed) ? d.changed : []
        const labels = changed.map((k) => FIELD_LABELS_ES[k] || k)
        const n = Number.isInteger(d.submissionNumber) ? d.submissionNumber : 1
        const link = adminUrl()

        const subject = d.isFirst
            ? `Nueva documentación: ${project} (entrega ${n})`
            : `${project} modificó su documentación: ${changed.length} campo${changed.length === 1 ? "" : "s"} (entrega ${n})`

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
      ${label("01", d.isFirst ? "Nueva documentación" : "Modificación de documentación")}
      ${title(project)}
    </td></tr>
    <tr><td class="dd-pad" style="padding:28px 44px 8px;">
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
        ${row("01", "Cliente", escapeHtml(client))}
        ${row("02", "Email", `<a href="mailto:${escapeHtml(d.clientEmail)}" style="color:${C.white};text-decoration:none;border-bottom:1px solid ${C.blue};">${escapeHtml(d.clientEmail)}</a>`)}
        ${row("03", "Entrega", `${n} · <span style="color:${C.blue};">pendiente de revisión</span>`)}
        ${row("04", "Campos", `${changed.length}`)}
      </table>
    </td></tr>
    ${labels.length ? `<tr><td class="dd-pad" style="padding:20px 44px 8px;">
      ${label("05", d.isFirst ? "Lo que cargó" : "Lo que cambió")}
      <p style="margin:0;padding:0 0 0 18px;border-left:1px solid ${C.blue};font-family:${SANS};font-size:15px;line-height:1.8;color:${C.white};">${labels.map(escapeHtml).join("<br>")}</p>
    </td></tr>` : ""}
    <tr><td class="dd-pad" style="padding:28px 44px 36px;">
      ${lineButton(link, "Revisar en el panel")}
    </td></tr>`

        const text = [
            d.isFirst ? "NUEVA DOCUMENTACIÓN" : "MODIFICACIÓN DE DOCUMENTACIÓN",
            `Proyecto: ${project}`,
            `Cliente: ${client} · ${d.clientEmail}`,
            `Entrega ${n} · pendiente de revisión`,
            "",
            ...(labels.length ? [d.isFirst ? "Lo que cargó:" : "Lo que cambió:", ...labels.map((l) => `- ${l}`), ""] : []),
            link,
        ].join("\n")

        const fromAddress = EMAIL_RE.test(env("ONBOARDING_FROM")) ? env("ONBOARDING_FROM") : EMAIL_FROM
        const replyTo = EMAIL_RE.test(String(d.clientEmail || "")) ? { name: senderName(client), address: d.clientEmail } : undefined

        await sendMail({
            from: { name: `${senderName(project)} · Onboarding`, address: fromAddress },
            to: { name: SENDER_NAME, address: contactInbox() },
            ...(replyTo ? { replyTo } : {}),
            subject,
            html: layout({
                lang: "es-AR",
                docTitle: subject,
                preheader: `${client} envió la entrega ${n} de ${project}.`,
                body,
                footNote: `Respondé este mail para contestarle directamente a ${escapeHtml(client)}.`,
            }),
            text,
        })
        return { sent: true }
    } catch (error) {
        console.error("❌ [mail] Error avisando a DeepDev (onboarding):", error?.code, error?.responseCode, esProduccion ? "" : error?.message)
        return { sent: false }
    }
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
    const v = currentLegalVersions()
    const legalLine = `términos v${v.terms} · privacidad v${v.privacy} · cookies v${v.cookies}`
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
        ${row("07", "Términos", `Aceptados el ${escapeHtml(acceptedAt)}<br><span style="color:${C.muted};font-size:14px;">${escapeHtml(legalLine)}</span>`)}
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
        `Términos y privacidad: aceptados el ${acceptedAt} (${legalLine})`,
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

    // Tienen que ser las versiones vigentes de términos, privacidad y cookies:
    // si el front quedó con una versión vieja, se pide recargar y aceptar la nueva
    const outdated = outdatedLegal(body.legal)
    if (outdated.length) {
        return res.status(409).json({ code: "LEGAL_OUTDATED", outdated, current: currentLegalVersions() })
    }

    const { errors, data } = validate(body)
    if (errors.length) {
        return res.status(400).json({ code: "VALIDATION", fields: errors })
    }

    try {
        const mail = buildContactMail(data)
        await sendMail({
            from: FROM(),
            to: { name: SENDER_NAME, address: contactInbox() },
            // Responder el mail le contesta al cliente, sin que figure como remitente
            replyTo: { name: `${data.name} ${data.lastName}`, address: data.email },
            ...mail,
        })
        console.log(`✅ [contact] Brief recibido (${data.country})`)
        return res.status(201).json({ ok: true })
    } catch (error) {
        console.error("❌ [contact] Brevo error:", error?.code, error?.responseCode, esProduccion ? "" : error?.message)
        return res.status(502).json({ code: "MAIL_FAILED" })
    }
})

module.exports = contactRouter
// Se cuelga del router (que sigue siendo una función) para que app.use() lo acepte
module.exports.sendVerificationEmail = sendVerificationEmail
module.exports.sendPasswordResetEmail = sendPasswordResetEmail
module.exports.isFirebaseLimit = isFirebaseLimit
module.exports.pickLanguage = pickLanguage
module.exports.sendOnboardingEmail = sendOnboardingEmail
module.exports.sendOnboardingAdminEmail = sendOnboardingAdminEmail