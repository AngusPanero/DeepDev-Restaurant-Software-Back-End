// ─────────────────────────────────────────────────────────────────────────────
// Mails de los pedidos online (usa el mismo SMTP y diseño que contactRouter).
//
//   received → "Recibimos tu pedido": detalle, total y que NO se cobra hasta que
//              el restaurante lo confirme. Link para seguir el estado.
//   accepted → confirmado y cobrado, hora aproximada y código para el mostrador.
//   rejected → rechazado o sin respuesta: el motivo que puso el restaurante, lo
//              que no hay, que NO se cobró, y un link para volver a pedir.
//   ready    → listo para retirar / sale en breve.
//   Reparto (si el restaurante tiene repartidores):
//   accepted → además lleva el PIN de entrega (4 dígitos: solo el cliente lo tiene)
//   on_route → salió el repartidor (con el PIN)
//   near     → está llegando
//   absent   → pasó y no había nadie: hora, PIN y teléfono del local
//   pickup   → lo puedes retirar en el local con tu PIN
//   delivered→ entregado (en mano, recepción, puerta o a quién)
//
// Seguridad: la dirección sale SIEMPRE del pedido guardado (validada al pagar
// y solo después de que Stripe autorizó la tarjeta: nadie puede usar esto para
// mandar mails a cualquiera). Todo texto que viene de la base o del cliente pasa
// a una línea y se escapa. Los links los arma el servidor. Nunca lanza.
// ─────────────────────────────────────────────────────────────────────────────
const { mailKit } = require("./contactRouter")
const { transporter, EMAIL_FROM, layout, escapeHtml, label, title, paragraph, lineButton, C, SANS, DISPLAY, oneLine, singleLine, EMAIL_RE } = mailKit

const REASONS = {
    sin_stock: "Algunos productos no están disponibles en este momento.",
    cerrado: "El local no puede tomar pedidos ahora.",
    demora: "El local tiene mucha demora y no llegaría a tiempo.",
    direccion: "No llegamos a esa dirección.",
    otro: "",
    sin_respuesta: "El local no pudo responder a tiempo.",
    pago: "No se pudo confirmar el pago con tu tarjeta.",
}

function money(cents, currency) {
    const loc = currency === "ARS" ? "es-AR" : currency === "CHF" ? "de-CH" : "es-ES"
    return new Intl.NumberFormat(loc, { style: "currency", currency }).format((cents || 0) / 100)
}
function timeIn(date, tz) {
    try { return new Intl.DateTimeFormat("es-ES", { timeZone: tz || "UTC", hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).format(new Date(date)) } catch { return "" }
}
const row = (key, value, accent = false) => `
      <tr><td style="padding:12px 0;border-top:1px solid ${C.line};">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
          <td valign="top" style="font-family:${SANS};font-size:14px;line-height:1.5;color:${C.muted};">${key}</td>
          <td valign="top" align="right" style="font-family:${DISPLAY};font-size:16px;line-height:1.4;font-weight:500;color:${accent ? C.blue : C.white};white-space:nowrap;">${value}</td>
        </tr></table>
      </td></tr>`
const section = (inner, pad = "16px 44px 8px") => `<tr><td class="dd-pad" style="padding:${pad};">${inner}</td></tr>`
const table = (rows) => `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">${rows}</table>`

// Detalle del pedido: cada línea con sus opciones y su nota; los platos de un menú van debajo del menú
function detail(order) {
    const cur = order.currency
    const rows = []
    const text = []
    for (const l of order.lines) {
        const inSet = l.kind === "item" && l.setRef
        const opts = (l.options || []).map((o) => oneLine(o.name, 60)).filter(Boolean).join(", ")
        const name = `${inSet ? "&nbsp;&nbsp;&nbsp;· " : `${l.qty} × `}${escapeHtml(oneLine(l.name, 80))}`
        const sub = [opts, l.note ? `“${oneLine(l.note, 120)}”` : ""].filter(Boolean).map(escapeHtml).join(" · ")
        const price = inSet && !l.unitCents ? "" : money(l.unitCents * l.qty, cur)
        rows.push(row(`${name}${sub ? `<br><span style="font-size:13px;color:${C.faint};">${sub}</span>` : ""}`, escapeHtml(price)))
        text.push(`${inSet ? "   · " : `${l.qty} × `}${oneLine(l.name, 80)}${opts ? ` (${opts})` : ""}${price ? ` — ${price}` : ""}`)
    }
    const totals = [
        row("Subtotal", escapeHtml(money(order.subtotalCents, cur))),
        ...(order.deliveryFeeCents ? [row("Envío", escapeHtml(money(order.deliveryFeeCents, cur)))] : []),
        ...(order.discountCents ? [row(escapeHtml(oneLine(order.discount?.label || "Descuento", 80)), `−${escapeHtml(money(order.discountCents, cur))}`)] : []),
        row("<b>Total</b>", escapeHtml(money(order.totalCents, cur)), true),
    ]
    text.push("", `Total: ${money(order.totalCents, cur)}`)
    return { html: table(rows.join("") + totals.join("")), text: text.join("\n") }
}

function where(order, branch) {
    if (order.channel === "delivery" && order.delivery) {
        const d = order.delivery
        return `Envío a ${[d.street, d.floor, d.city].map((x) => oneLine(x, 120)).filter(Boolean).join(", ")}`
    }
    return `Recoger en ${oneLine(branch?.name, 80)}${branch?.address?.street ? ` · ${oneLine(branch.address.street, 120)}` : ""}`
}

const PLACE_TEXT = { hand: "en mano", reception: "en recepción o portería", door: "en la puerta", other: "a otra persona", local: "en el local" }
// Bloque grande con el PIN (lo dice el cliente al repartidor)
const pinLine = (pin) => (/^\d{4}$/.test(String(pin || "")) ? `Tu PIN de entrega es <b style="font-size:22px;letter-spacing:0.18em;">${pin}</b>. Díselo al repartidor solo cuando tengas el pedido.` : "")

const KINDS = {
    received: (o, b) => ({
        subject: `Recibimos tu pedido #${o.code}`,
        label: "Pedido recibido",
        title: "Recibimos tu pedido",
        intro: [
            `El restaurante tiene que confirmarlo. <b>Hasta que lo confirme no se cobra nada</b>: el importe solo queda reservado en tu tarjeta.`,
            `Si no lo puede aceptar, la reserva se libera sola y te avisamos por aquí.`,
        ],
        button: "Ver el estado del pedido",
        foot: "Si cerraste la página, sigue el estado desde este email (revisa también la carpeta de spam o promociones).",
    }),
    accepted: (o, b, x = {}) => ({
        subject: `Tu pedido #${o.code} está confirmado`,
        label: "Pedido confirmado",
        title: "Pedido confirmado",
        intro: [
            `El restaurante aceptó tu pedido y ya se cobró <b>${escapeHtml(money(o.totalCents, o.currency))}</b>.`,
            o.decision?.readyAt
                ? (o.channel === "delivery" ? `Sale aproximadamente a las <b>${escapeHtml(timeIn(o.decision.readyAt, b?.timezone))}</b>.` : `Estará listo aproximadamente a las <b>${escapeHtml(timeIn(o.decision.readyAt, b?.timezone))}</b>. Di el código <b>#${escapeHtml(o.code)}</b> en el mostrador.`)
                : "",
            o.channel === "delivery" ? pinLine(x.pin) : "",
        ].filter(Boolean),
        button: "Ver el estado del pedido",
        foot: o.channel === "delivery" && x.pin ? "No compartas el PIN por mensaje: el repartidor lo necesita para entregarte el pedido." : "Gracias por tu pedido.",
    }),
    on_route: (o, b, x = {}) => ({
        subject: `Tu pedido #${o.code} va en camino`,
        label: "En camino",
        title: "Tu pedido va en camino",
        intro: [`${x.driverName ? escapeHtml(oneLine(x.driverName, 40)) : "El repartidor"} ya salió del local con tu pedido.`, pinLine(x.pin)].filter(Boolean),
        button: "Seguir el pedido",
        foot: "Ten el teléfono a mano por si el repartidor necesita llamarte.",
    }),
    near: (o, b, x = {}) => ({
        subject: `Tu pedido #${o.code} está llegando`,
        label: "Llegando",
        title: "Está llegando",
        intro: [`${x.driverName ? escapeHtml(oneLine(x.driverName, 40)) : "El repartidor"} está a pocos minutos. Ten a mano tu PIN de entrega.`],
        button: "Ver mi PIN",
        foot: "",
    }),
    absent: (o, b, x = {}) => ({
        subject: `Pasamos con tu pedido #${o.code} y no había nadie`,
        label: "No pudimos entregarlo",
        title: "No había nadie",
        intro: [
            `El repartidor pasó por tu dirección a las <b>${escapeHtml(timeIn(x.at || new Date(), b?.timezone))}</b> y no pudo entregarte el pedido.`,
            x.localPhone ? `Llama al local al <b>${escapeHtml(oneLine(x.localPhone, 30))}</b> para coordinar un nuevo intento o pasar a buscarlo.` : "El local se va a comunicar contigo para coordinar un nuevo intento o que pases a buscarlo.",
            pinLine(x.pin),
        ].filter(Boolean),
        button: "Ver el estado del pedido",
        foot: "Guarda este email: queda como registro de la visita.",
    }),
    pickup: (o, b, x = {}) => ({
        subject: `Puedes retirar tu pedido #${o.code} en el local`,
        label: "Retiro en el local",
        title: "Pásalo a buscar",
        intro: [
            `Tu pedido te espera en <b>${escapeHtml(oneLine(b?.name, 80))}</b>${b?.address?.street ? ` (${escapeHtml(oneLine(b.address.street, 120))})` : ""}.`,
            pinLine(x.pin).replace("al repartidor solo cuando tengas el pedido", "en el mostrador para retirarlo"),
            x.localPhone ? `Teléfono del local: <b>${escapeHtml(oneLine(x.localPhone, 30))}</b>.` : "",
        ].filter(Boolean),
        button: "Ver el estado del pedido",
        foot: "",
    }),
    delivered: (o, b, x = {}) => ({
        subject: `Tu pedido #${o.code} fue entregado`,
        label: "Entregado",
        title: "Pedido entregado",
        intro: [
            `Lo entregamos ${escapeHtml(PLACE_TEXT[x.place] || "")}${x.place === "other" && x.receiverName ? ` (${escapeHtml(oneLine(x.receiverName, 80))})` : ""}.`,
            ["reception", "door", "other"].includes(x.place) ? "En la página del pedido puedes ver la foto de la entrega durante 15 días." : "",
        ].filter(Boolean),
        button: "Ver el pedido",
        foot: "¡Que lo disfrutes!",
    }),
    rejected: (o, b) => {
        const code = o.decision?.reasonCode || (o.status === "expired" ? "sin_respuesta" : "otro")
        const missing = (o.decision?.unavailable || []).map((u) => oneLine(u.name, 80)).filter(Boolean)
        return {
            subject: `Tu pedido #${o.code} no se pudo confirmar`,
            label: "Pedido no confirmado",
            title: "No se pudo confirmar",
            intro: [
                escapeHtml(REASONS[code] || ""),
                o.decision?.reason ? `Mensaje del local: “${escapeHtml(oneLine(o.decision.reason, 200))}”` : "",
                missing.length ? `No hay: <b>${missing.map(escapeHtml).join(", ")}</b>.` : "",
                `<b>No se cobró nada.</b> La reserva de tu tarjeta se libera sola (según tu banco puede tardar unos días en desaparecer del extracto).`,
            ].filter(Boolean),
            button: missing.length ? "Volver a pedir sin esos productos" : "Volver a pedir",
            reorder: true,
            foot: "Desde el link puedes pedir lo que sí hay y añadir otra cosa si quieres.",
        }
    },
    ready: (o, b) => ({
        subject: o.channel === "delivery" ? `Tu pedido #${o.code} sale en breve` : `Tu pedido #${o.code} está listo`,
        label: o.channel === "delivery" ? "Pedido en camino" : "Listo para recoger",
        title: o.channel === "delivery" ? "Sale en breve" : "Ya está listo",
        intro: [o.channel === "delivery" ? "Tu pedido está listo y sale en breve." : `Ya puedes pasar a recogerlo. Di el código <b>#${escapeHtml(o.code)}</b> en el mostrador.`],
        button: "Ver el estado del pedido",
        foot: "",
    }),
}

// kind: received | accepted | rejected | ready | on_route | near | absent | pickup | delivered
async function send(kind, { order, restaurant, branch, link, reorderLink, extra }) {
    try {
        const to = singleLine(String(order?.customer?.email || "")).toLowerCase()
        if (!to || to.length > 254 || !EMAIL_RE.test(to) || !KINDS[kind]) return { sent: false, invalid: true }
        const t = KINDS[kind](order, branch, extra || {})
        const brand = oneLine(restaurant, 80) || oneLine(branch?.name, 80) || "Restaurante"
        const det = detail(order)
        const href = t.reorder ? reorderLink : link
        const body = [
            section(`${label(`#${escapeHtml(order.code)}`, t.label)}${title(t.title)}`, "40px 44px 8px"),
            section(t.intro.map((p) => paragraph(p)).join(""), "20px 44px 4px"),
            section(paragraph(escapeHtml(where(order, branch)), C.white), "0 44px 4px"),
            section(det.html, "8px 44px 8px"),
            section(lineButton(href, t.button), "24px 44px 28px"),
            t.foot ? section(paragraph(escapeHtml(t.foot), C.faint), "0 44px 24px") : "",
        ].join("")
        const subject = singleLine(`${t.subject} · ${brand}`)
        const plain = [t.title, "", ...t.intro.map((p) => p.replace(/<[^>]+>/g, "")), "", where(order, branch), "", det.text, "", `${t.button}: ${href}`, "", t.foot].join("\n")
        await transporter.sendMail({
            from: { name: brand.replace(/["<>]/g, "").slice(0, 60), address: EMAIL_FROM },
            to, subject,
            html: layout({ lang: "es", docTitle: subject, preheader: t.intro[0].replace(/<[^>]+>/g, "").slice(0, 120), body, footNote: escapeHtml(`Pedido online #${order.code}`), brand: escapeHtml(brand), footLine: escapeHtml(brand) }),
            text: plain,
        })
        return { sent: true }
    } catch (error) {
        console.error("❌ [mail] Pedido online:", kind, error?.code, error?.responseCode)
        return { sent: false }
    }
}

module.exports = { send, REASONS }