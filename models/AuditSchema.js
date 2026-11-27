const mongoose = require("mongoose");

const AuthAuditSchema = new mongoose.Schema({
  uid: {
    type: String,
    index: true
  },
  // No es obligatorio: los registros por IP (visitas sin sesión a la zona
  // admin) no tienen email. Antes era required y esos registros fallaban.
  email: {
    type: String,
    default: null,
    index: true
  },
  event: {
    type: String,
    enum: [
      "login",
      "logout",
      "token_refresh",
      "login_failed",
      "login-failed",    // contador de contraseñas mal (lo usa /login)
      "login-pin-failed", // clave de firma mal en el login del admin
      "session_expired",
      "forced_logout",
      "invalid_token",
      "security-threat", // usuario que rompió el PrivateRoute (verifyZoneAccess)
      "intrusion-ip",    // visitas a la zona admin sin sesión válida, por IP
      "intrusion-user",   // usuario logueado no admin llamando a la API de admin
      "mail-cooldown-verify",
      "mail-cooldown-reset"
    ],
    required: true,
    index: true
  },
  ip: {
    type: String,
    index: true
  },
  userAgent: String,
  country: String,

  createdAt: {
    type: Date,
    default: Date.now,
    immutable: true,
    index: true
  },
  metadata: {
    type: mongoose.Schema.Types.Mixed,
    default: {}
  },
  attempts: {
    type: Number,
    default: 0
  },
  lastAttemptAt: Date

}, { versionKey: false });

// Búsquedas de los contadores: un documento por IP y uno por usuario
AuthAuditSchema.index({ event: 1, ip: 1 });
AuthAuditSchema.index({ event: 1, uid: 1 });

module.exports = mongoose.model("AuthAudit", AuthAuditSchema);