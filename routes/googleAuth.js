// Conectar / desconectar la cuenta de Google de la cuenta admin (adminMiddleware).
const crypto = require("crypto");
const express = require("express");
const { rateLimit, ipKeyGenerator } = require("express-rate-limit");
const {
  config,
  SCOPES,
  REQUIRED_SCOPES,
  OAUTH_COOKIE,
  cookieBase,
  seal,
  unseal,
  newClient,
  saveLink,
  readRefreshToken,
  removeLink,
  adminMiddleware,
  checkOrigin,
  clientIp,
} = require("../lib/google");

const googleAuthRouter = express.Router();
const OAUTH_TTL = 10 * 60 * 1000;

googleAuthRouter.use(
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 40,
    keyGenerator: (req) => ipKeyGenerator(clientIp(req)),
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: { code: "rate-limit" },
  })
);
googleAuthRouter.use(express.json({ limit: "10kb" }));
googleAuthRouter.use(checkOrigin);
googleAuthRouter.use((req, res, next) => {
  res.set("Cache-Control", "no-store");
  next();
});

const safeEqual = (a, b) => {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

const back = (res, result) => res.redirect(303, `${config.returnOrigin}${config.returnPath}?google=${result}`);

// Paso 1: el usuario (ya logueado en tu app) va a Google.
googleAuthRouter.get("/connect", adminMiddleware, async (req, res, next) => {
  try {
    const client = newClient();
    const state = crypto.randomBytes(24).toString("base64url");
    const { codeVerifier, codeChallenge } = await client.generateCodeVerifierAsync();
    // El uid viaja cifrado en la cookie: en la vuelta se exige que sea el mismo usuario.
    res.cookie(OAUTH_COOKIE, seal({ u: req.user.uid, s: state, v: codeVerifier, exp: Date.now() + OAUTH_TTL }, "oauth"), {
      ...cookieBase,
      maxAge: OAUTH_TTL,
    });
    res.redirect(
      303,
      client.generateAuthUrl({
        access_type: "offline",
        prompt: "consent",
        scope: SCOPES,
        state,
        code_challenge: codeChallenge,
        code_challenge_method: "S256",
        ...(req.user.email ? { login_hint: String(req.user.email) } : {}),
      })
    );
  } catch (err) {
    next(err);
  }
});

// Paso 2: Google vuelve acá.
googleAuthRouter.get("/callback", adminMiddleware, async (req, res) => {
  const pending = unseal(req.cookies?.[OAUTH_COOKIE], "oauth");
  res.clearCookie(OAUTH_COOKIE, cookieBase);

  const { code, state, error } = req.query;
  if (error) return back(res, "denied");
  if (typeof code !== "string" || typeof state !== "string" || code.length > 2048 || !pending) return back(res, "state");
  if (!safeEqual(state, pending.s) || pending.u !== req.user.uid) return back(res, "state");

  const client = newClient();
  try {
    const { tokens } = await client.getToken({ code, codeVerifier: pending.v });
    const revoke = () => client.revokeToken(tokens.refresh_token || tokens.access_token).catch(() => {});
    if (!tokens.id_token) return back(res, "token");
    const ticket = await client.verifyIdToken({ idToken: tokens.id_token, audience: config.clientId });
    const p = ticket.getPayload() || {};
    if (!p.email_verified) {
      revoke();
      return back(res, "token");
    }
    // Google deja destildar permisos en la pantalla de consentimiento.
    const granted = String(tokens.scope || "").split(" ");
    if (!REQUIRED_SCOPES.every((s) => granted.includes(s))) {
      revoke();
      return back(res, "scopes");
    }
    if (!tokens.refresh_token) return back(res, "offline");
    await saveLink(req.user.uid, p.email, tokens.refresh_token, granted);
    return back(res, "connected");
  } catch (err) {
    console.error("Google callback:", String(err?.message || err).slice(0, 200));
    return back(res, "token");
  }
});

googleAuthRouter.get("/status", adminMiddleware, async (req, res) => {
  const found = await readRefreshToken(req.user.uid).catch(() => null);
  res.json({ connected: Boolean(found), email: found?.email || null });
});

googleAuthRouter.post("/disconnect", adminMiddleware, async (req, res) => {
  await removeLink(req.user.uid).catch((err) => console.error("Google disconnect:", String(err?.message).slice(0, 200)));
  res.status(204).end();
});

module.exports = googleAuthRouter;