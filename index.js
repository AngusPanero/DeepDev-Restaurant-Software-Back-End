require("dotenv").config()

// ─── Variables obligatorias ───────────────────────────────────────────────────
// Se validan ANTES de cargar cualquier router: firebase.js y Mongo las usan al
// importarse. Si falta una, el servidor no arranca y dice cuál (nunca su valor).
const REQUIRED_ENV = [
    "PORT",
    "FRONT_END",
    "FIREBASE_PROJECT_ID",
    "FIREBASE_PRIVATE_KEY",
    "FIREBASE_CLIENT_EMAIL",
    "FIREBASE_API_KEY",
    "MONGO_URI",
    "ADMIN_SIGN_PEPPER",
    "ADMIN_SIGN_PIN_HASH",
    "ADMIN_ACCESS_PIN_HASH",
    "CURRENCY",
]
const missingEnv = REQUIRED_ENV.filter((key) => !String(process.env[key] || "").trim())
if (missingEnv.length) {
    console.error(`Faltan variables de entorno: ${missingEnv.join(", ")} 🔴`)
    process.exit(1)
}
// Moneda de la instalación: una sola, fija, y los precios se calculan en el back con ella
if (!["EUR", "CHF", "ARS"].includes(String(process.env.CURRENCY).trim().toUpperCase())) {
    console.error("CURRENCY tiene que ser EUR, CHF o ARS 🔴")
    process.exit(1)
}
// Las dos claves del superadmin tienen que ser distintas (distinto hash no alcanza:
// cada hash lleva su sal; esto solo frena pegar la misma variable dos veces)
if (String(process.env.ADMIN_SIGN_PIN_HASH).trim() === String(process.env.ADMIN_ACCESS_PIN_HASH).trim()) {
    console.error("ADMIN_ACCESS_PIN_HASH y ADMIN_SIGN_PIN_HASH no pueden ser iguales 🔴")
    process.exit(1)
}

const express = require("express")
const cors = require("cors")
const helmet = require("helmet")
const cookieParser = require("cookie-parser")
const dbConnection = require("./config/mongoose")
const authRouter = require("./routes/authRouter")
const contactRouter = require("./routes/contactRouter")
const firebaseRouter = require("./routes/firebaseRouter")
const superAdminRouter = require("./routes/superAdminRouter")
const adminRouter = require("./routes/adminRouter")
const deviceRouter = require("./routes/deviceRouter")
const menuRouter = require("./routes/menuRouter")
const tableRouter = require("./routes/tableRouter")
const kitchenRouter = require("./routes/kitchenRouter")
const reservationRouter = require("./routes/reservationRouter")
const stripeRouter = require("./routes/stripeRouter")
const loyaltyRouter = require("./routes/loyaltyRouter")
const metricsRouter = require("./routes/metricsRouter")
const syncRouter = require("./routes/syncRouter")
const scheduleRouter = require("./routes/scheduleRouter")
const taskRouter = require("./routes/taskRouter")
const cashRouter = require("./routes/cashRouter")
// Pedidos online (archivos propios: sin el módulo "pedidos_online" responden 404)
const onlineRouter = require("./routes/onlineRouter")
const stripeRouterOnline = require("./routes/stripeRouterOnline")
const driverRouter = require("./routes/driverRouter")
const googleAuthRouter = require("./routes/googleAuth")
const driveRouter = require("./routes/drive")
const meetingRouter = require("./routes/meetings")
const loyaltyJobs = require("./jobs/loyaltyJobs")
const { statusRoute, maintenanceGuard } = require("./middleware/maintenance")

const app = express()
const PORT = process.env.PORT
const esProduccion = process.env.NODE_ENV === "production"

app.set("trust proxy", 1) // Render pone la IP real en req.ip (detrás de Cloudflare se usa cf-connecting-ip)

dbConnection()

const cleanOrigin = (value) =>
    String(value || "").trim().replace(/^(["'])(.*)\1$/, "$2").trim().replace(/\/+$/, "")

const withAndWithoutWww = (origin) => {
    try {
        const url = new URL(origin)
        const host = url.hostname.startsWith("www.") ? url.hostname.slice(4) : `www.${url.hostname}`
        return [origin, `${url.protocol}//${host}${url.port ? `:${url.port}` : ""}`]
    } catch {
        return [origin]
    }
}

const ALLOWED_ORIGINS = [...new Set([
    cleanOrigin(process.env.API_BACKEND_URL),
    cleanOrigin(process.env.BACKEND_RENDER_URL),
    ...withAndWithoutWww(cleanOrigin(process.env.FRONT_END)),
    cleanOrigin(process.env.FRONT_END_WWW),
    // localhost y el túnel de pruebas (ngrok) solo fuera de producción
    esProduccion ? "" : cleanOrigin(process.env.LOCAL_HOST),
    esProduccion ? "" : cleanOrigin(process.env.DEV_TUNNEL_URL),
].filter((origin) => /^https?:\/\/[^/\s]+$/.test(origin)))]

console.log("🌐 CORS habilitado para:", ALLOWED_ORIGINS.join(" · ") || "(ninguno: revisá FRONT_END)")

// ─── Encabezados de seguridad ─────────────────────────────────────────────────
// Saca X-Powered-By y agrega HSTS, nosniff, frameguard, etc. Es una API JSON:
// no sirve HTML, así que la configuración por defecto alcanza.
app.use(helmet())

app.use(cors({
    origin: ALLOWED_ORIGINS,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE"],
    credentials: true,
    // X-Device-*: firma de los equipos del local (deviceRouter) · X-App-Build: versión de la app instalada
    allowedHeaders: ["Content-Type", "Authorization", "X-Requested-With", "X-Device-Ts", "X-Device-Nonce", "X-Device-Sig", "X-App-Build", "X-Offline-At", "X-Offline-Seq"]
}))

// ─── Webhook de Stripe ────────────────────────────────────────────────────────
// ACÁ, antes de express.json(): la firma se verifica sobre el body crudo (express.raw).
// Antes del modo mantenimiento también: Stripe tiene que poder avisar pagos siempre.
app.post("/stripe/webhook", ...stripeRouter.webhook)
app.post("/stripe/webhook-online", ...stripeRouterOnline.webhook) // pedidos online: endpoint y secret propios

/*ART SYSTEM: Drive va antes del express.json global (trae su propio límite por ruta, 10 MB para guardar un Word)*/
app.use("/api/google/drive", cookieParser(), driveRouter)

// Express 5 ya trae el parser de JSON: body-parser no hace falta.
// En /device se guarda además el body crudo: la firma del equipo se verifica
// sobre los bytes exactos que mandó, no sobre el JSON ya re-armado.
app.use(express.json({
    limit: "100kb",
    verify: (req, _res, buf) => { if (req.url.startsWith("/device/")) req.rawBody = Buffer.from(buf) },
}))

app.use(cookieParser())

// Health check de Render (Settings → Health Check Path: /api/status)
app.get("/api/status", statusRoute)
app.use(maintenanceGuard)

app.use(authRouter)
app.use(contactRouter)
app.use(firebaseRouter)
app.use(superAdminRouter)
app.use(adminRouter)
app.use(menuRouter)
app.use(deviceRouter)
app.use(tableRouter)
app.use(kitchenRouter)
app.use(reservationRouter)
app.use(stripeRouter)
app.use(loyaltyRouter)
app.use(metricsRouter)
app.use(syncRouter)
app.use(scheduleRouter)
app.use(taskRouter)
app.use(cashRouter)
app.use(onlineRouter)
app.use(stripeRouterOnline)
app.use(driverRouter)

/*ART SYSTEM*/
app.use("/api/google/meetings", meetingRouter);
app.use("/api/google", googleAuthRouter);

app.use((req, res) => {
    res.status(404).json({ code: "NOT_FOUND" })
})

// ─── Errores ──────────────────────────────────────────────────────────────────
// Al cliente: siempre un código genérico, sin stack ni detalles de Mongo.
// En los logs: el error completo (sin el body, que puede traer contraseñas o PINs).
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
    if (err?.type === "entity.too.large") {
        return res.status(413).json({ code: "PAYLOAD_TOO_LARGE" })
    }
    if (err?.type === "entity.parse.failed") {
        return res.status(400).json({ code: "INVALID_JSON" })
    }
    console.error(`Error no controlado 🔴 ${req.method} ${req.originalUrl}`, err)
    if (res.headersSent) return
    return res.status(500).json({ code: "INTERNAL_ERROR" })
})

process.on("unhandledRejection", (reason) => {
    console.error("Promesa rechazada sin manejar 🔴", reason)
})

app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server listening🟢`)
    // Club de fidelización: cumpleaños, "te extrañamos" y vencimientos (cada 30 min, una instancia a la vez)
    loyaltyJobs.start()
})