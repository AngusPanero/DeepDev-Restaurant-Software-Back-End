const { rateLimit, ipKeyGenerator } = require("express-rate-limit")

// IP real del cliente, misma regla que authRouter y adminMiddleware:
// cf-connecting-ip solo se cree si el back está detrás del proxy de Cloudflare.
// Sin esto, detrás de Cloudflare el límite se contaba por la IP de Cloudflare
// y un solo atacante podía bloquear el login de todos los usuarios.
const TRUST_CF = String(process.env.BEHIND_CLOUDFLARE || "").trim() === "true"

const clientKey = (req) => {
    const cfIp = TRUST_CF ? req.headers["cf-connecting-ip"] : null
    // ipKeyGenerator agrupa las IPv6 por subred: si no, un atacante con IPv6
    // cambia de dirección en cada pedido y nunca llega al límite
    return ipKeyGenerator(String(cfIp || req.ip || "unknown"))
}

const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, // 15 min
    limit: 10,                // pedidos por IP en la ventana
    standardHeaders: "draft-8",
    legacyHeaders: false,
    keyGenerator: clientKey,
    message: {
        code: "TOO_MANY_REQUESTS",
        message: "Comportamiento sospechoso... Demasiadas solicitudes, intentá más tarde"
    },
    skipSuccessfulRequests: false,
})

module.exports = loginLimiter
// Para los límites propios de los equipos del local (deviceRouter)
module.exports.clientKey = clientKey