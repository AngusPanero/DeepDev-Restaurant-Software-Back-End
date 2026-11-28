// ═══════════════════════════════════════════════════════════════════════════════
//  Claves de firma. Mismo esquema que Hidden Security:
//   1. HMAC-SHA256 con un "pepper" secreto (ADMIN_SIGN_PEPPER): sin el pepper
//      el hash no sirve, ni probando todas las combinaciones posibles.
//   2. scrypt con salt aleatorio (función lenta, resistente a GPU).
//   3. Comparación en tiempo constante (timingSafeEqual).
//
//  Dos usos:
//   - Clave del panel (4 dígitos): el hash vive en ADMIN_SIGN_PIN_HASH → verifyPin(pin)
//   - signPin de cada empleado (4 a 6 dígitos): el hash vive en Employee.signPinHash
//     → hashPin(pin, EMPLOYEE_PIN_REGEX) / verifyPinHash(pin, hash, EMPLOYEE_PIN_REGEX)
//
//  En el servidor solo viven los HASHES y el PEPPER, nunca la clave en texto plano.
//  Formato del hash:  scrypt:N:r:p:<saltBase64>:<hashBase64>
// ═══════════════════════════════════════════════════════════════════════════════
const crypto = require("crypto");
const { promisify } = require("util");

const scryptAsync = promisify(crypto.scrypt);

const PIN_REGEX = /^\d{4}$/;            // clave del panel
const EMPLOYEE_PIN_REGEX = /^\d{4,6}$/; // signPin de empleados
const KEY_LEN = 64;
const DEFAULTS = { N: 16384, r: 8, p: 1 };

// PINs triviales que no se aceptan al crear o cambiar una clave
const WEAK_PINS = new Set(["0000", "1111", "1234", "4321", "2222", "3333", "4444", "5555", "6666", "7777", "8888", "9999", "123456", "000000", "111111", "654321"]);

function getPepper() {
    const pepper = process.env.ADMIN_SIGN_PEPPER;
    if (!pepper || pepper.length < 32) {
        throw new Error("ADMIN_SIGN_PEPPER no configurado o demasiado corto");
    }
    return pepper;
}

function pepperize(pin) {
    return crypto.createHmac("sha256", getPepper()).update(String(pin), "utf8").digest();
}

// Débil: de la lista, todos los dígitos iguales (7777) o una escalera (2345, 8765)
const isWeakPin = (pin) => {
    const s = String(pin);
    if (WEAK_PINS.has(s)) return true;
    if (/^(\d)\1+$/.test(s)) return true;
    const d = [...s].map(Number);
    const up = d.every((v, i) => i === 0 || v === d[i - 1] + 1);
    const down = d.every((v, i) => i === 0 || v === d[i - 1] - 1);
    return up || down;
};

async function hashPin(pin, regex = PIN_REGEX) {
    if (!regex.test(String(pin))) throw new Error("Formato de clave inválido");
    const { N, r, p } = DEFAULTS;
    const salt = crypto.randomBytes(16);
    const hash = await scryptAsync(pepperize(pin), salt, KEY_LEN, { N, r, p });
    return `scrypt:${N}:${r}:${p}:${salt.toString("base64")}:${hash.toString("base64")}`;
}

// Compara un PIN contra un hash guardado. Devuelve false ante cualquier dato raro.
async function verifyPinHash(pin, stored, regex = PIN_REGEX) {
    if (typeof pin !== "string" || !regex.test(pin)) return false;
    if (typeof stored !== "string") return false;

    const parts = stored.split(":");
    if (parts.length !== 6 || parts[0] !== "scrypt") return false;

    const [, N, r, p, saltB64, hashB64] = parts;
    const salt = Buffer.from(saltB64, "base64");
    const expected = Buffer.from(hashB64, "base64");
    if (!salt.length || !expected.length) return false;

    const candidate = await scryptAsync(pepperize(pin), salt, expected.length, {
        N: Number(N), r: Number(r), p: Number(p),
    });

    return candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected);
}

// Clave guardada en una variable de entorno (hash scrypt + pepper). Nunca se
// edita desde la app: se genera con un script en el servidor.
async function verifyEnvPin(pin, envKey) {
    if (typeof pin !== "string" || !PIN_REGEX.test(pin)) return false;

    const stored = process.env[envKey];
    if (!stored) throw new Error(`${envKey} no configurado`);
    if (stored.split(":").length !== 6 || !stored.startsWith("scrypt:")) {
        throw new Error(`${envKey} con formato inválido`);
    }
    return verifyPinHash(pin, stored, PIN_REGEX);
}

// Dos claves distintas para el superadmin, así una filtración no da las dos:
// - verifyPin: clave de FIRMA de acciones (la usa requireSignature)
// - verifyAccessPin: clave de ACCESO, segundo factor del login
const verifyPin = (pin) => verifyEnvPin(pin, "ADMIN_SIGN_PIN_HASH");
const verifyAccessPin = (pin) => verifyEnvPin(pin, "ADMIN_ACCESS_PIN_HASH");

module.exports = { hashPin, verifyPin, verifyAccessPin, verifyPinHash, isWeakPin, PIN_REGEX, EMPLOYEE_PIN_REGEX };