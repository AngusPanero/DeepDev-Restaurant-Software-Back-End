// Drive: listar, leer, editar (Word, Excel, PDF), guardar y exportar.
// Ojo: montalo ANTES de tu express.json global (cada guardado tiene su propio límite de tamaño).
const crypto = require("crypto");
const express = require("express");
const { Readable } = require("stream");
const { google } = require("googleapis");
const ExcelJS = require("exceljs");
const { PDFDocument, PDFTextField, PDFCheckBox, StandardFonts, rgb, degrees } = require("pdf-lib");
const { requireGoogle, checkOrigin, sendGoogleError } = require("../lib/google");

const driveRouter = express.Router();
driveRouter.use(requireGoogle);
driveRouter.use(checkOrigin);
driveRouter.use((req, res, next) => {
  res.set("Cache-Control", "no-store");
  next();
});

const MIME = {
  DOCX: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  XLSX: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  PDF: "application/pdf",
  GDOC: "application/vnd.google-apps.document",
  GSHEET: "application/vnd.google-apps.spreadsheet",
  FOLDER: "application/vnd.google-apps.folder",
  HTML: "text/html",
  TXT: "text/plain",
  CSV: "text/csv",
};
const SUPPORTED = [MIME.DOCX, MIME.XLSX, MIME.PDF, MIME.GDOC, MIME.GSHEET];
const KIND = { [MIME.DOCX]: "doc", [MIME.GDOC]: "doc", [MIME.XLSX]: "sheet", [MIME.GSHEET]: "sheet", [MIME.PDF]: "pdf" };
const NATIVE = new Set([MIME.GDOC, MIME.GSHEET]);
const EXPORTS = {
  doc: { pdf: MIME.PDF, docx: MIME.DOCX, txt: MIME.TXT },
  sheet: { pdf: MIME.PDF, xlsx: MIME.XLSX, csv: MIME.CSV },
  pdf: { pdf: MIME.PDF },
};
const EXT = { [MIME.PDF]: "pdf", [MIME.DOCX]: "docx", [MIME.TXT]: "txt", [MIME.XLSX]: "xlsx", [MIME.CSV]: "csv" };

// Tope de tamaño: alguien puede compartirte un archivo gigante o un zip bomb para tirar el server.
const MAX_BYTES = 20 * 1024 * 1024;
const MAX_ROWS = 500;
const MAX_COLS = 40;
const MAX_SHEETS = 30;
const ID_RE = /^[A-Za-z0-9_-]{10,200}$/;
const FIELDS = "id,name,mimeType,modifiedTime,size,parents,capabilities(canEdit)";

class HttpError extends Error {
  constructor(status, publicCode) {
    super(publicCode);
    this.status = status;
    this.publicCode = publicCode;
  }
}

const handle = (fn, context) => async (req, res) => {
  try {
    await fn(req, res);
  } catch (err) {
    if (err instanceof HttpError) return res.status(err.status).json({ code: err.publicCode });
    return sendGoogleError(res, err, context, req);
  }
};

driveRouter.param("id", (req, res, next, id) => {
  if (!ID_RE.test(id)) return res.status(400).json({ code: "drive/bad-id" });
  next();
});

const driveOf = (req) => google.drive({ version: "v3", auth: req.google });

const pickFile = (f) => ({
  id: f.id,
  name: f.name,
  mimeType: f.mimeType,
  modifiedTime: f.modifiedTime,
  size: f.size ? Number(f.size) : null,
  canEdit: Boolean(f.capabilities?.canEdit),
  kind: f.mimeType === MIME.FOLDER ? "folder" : KIND[f.mimeType] || null,
});

const toStream = (buf) => Readable.from(buf);
const cleanName = (s) => String(s).replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, 200);
const escapeQ = (s) => s.replace(/\\/g, "\\\\").replace(/'/g, "\\'");

async function getMeta(d, id, kind) {
  const { data } = await d.files.get({ fileId: id, fields: FIELDS, supportsAllDrives: true });
  if (!SUPPORTED.includes(data.mimeType)) throw new HttpError(415, "drive/unsupported");
  if (kind && KIND[data.mimeType] !== kind) throw new HttpError(415, "drive/wrong-kind");
  return data;
}

async function download(d, meta) {
  if (Number(meta.size) > MAX_BYTES) throw new HttpError(413, "drive/too-large");
  const res = await d.files.get({ fileId: meta.id, alt: "media", supportsAllDrives: true }, { responseType: "arraybuffer" });
  return Buffer.from(res.data);
}

async function exportAs(d, id, mimeType) {
  const res = await d.files.export({ fileId: id, mimeType }, { responseType: "arraybuffer" });
  const buf = Buffer.from(res.data);
  if (buf.length > MAX_BYTES) throw new HttpError(413, "drive/too-large");
  return buf;
}

// Temporales siempre en la raíz de TU unidad (nunca en carpetas compartidas) y se borran al terminar.
const tempName = () => `~dds-tmp-${crypto.randomBytes(6).toString("hex")}`;
async function cleanup(d, id) {
  await d.files.delete({ fileId: id }).catch((e) => console.error("No se pudo borrar un temporal:", e?.message));
}

async function withConverted(d, meta, targetMime, fn) {
  if (Number(meta.size) > MAX_BYTES) throw new HttpError(413, "drive/too-large");
  const { data } = await d.files.copy({
    fileId: meta.id,
    supportsAllDrives: true,
    fields: "id",
    requestBody: { name: tempName(), mimeType: targetMime, parents: ["root"] },
  });
  try {
    return await fn(data.id);
  } finally {
    await cleanup(d, data.id);
  }
}

async function withHtmlDoc(d, html, fn) {
  const { data } = await d.files.create({
    fields: "id",
    requestBody: { name: tempName(), mimeType: MIME.GDOC, parents: ["root"] },
    media: { mimeType: MIME.HTML, body: toStream(Buffer.from(html, "utf8")) },
  });
  try {
    return await fn(data.id);
  } finally {
    await cleanup(d, data.id);
  }
}

// Guardar: validación común del body.
function parseSave(body, meta) {
  if (!body || typeof body !== "object") throw new HttpError(400, "save/bad-body");
  const { mode, name, modifiedTime } = body;
  if (mode !== "overwrite" && mode !== "new") throw new HttpError(400, "save/bad-mode");
  // Control de concurrencia: si cambió en Drive desde que lo abriste, no se pisa.
  if (typeof modifiedTime !== "string" || modifiedTime !== meta.modifiedTime) throw new HttpError(409, "drive/conflict");
  if (mode === "overwrite" && !meta.capabilities?.canEdit) throw new HttpError(403, "drive/read-only");
  let finalName = null;
  if (mode === "new") {
    if (typeof name !== "string") throw new HttpError(400, "save/bad-name");
    finalName = cleanName(name);
    if (!finalName) throw new HttpError(400, "save/bad-name");
  }
  return { mode, name: finalName };
}

async function overwrite(d, meta, mimeType, buf) {
  const { data } = await d.files.update({
    fileId: meta.id,
    supportsAllDrives: true,
    fields: FIELDS,
    media: { mimeType, body: toStream(buf) },
  });
  return data;
}

async function createCopy(d, meta, name, targetMime, mediaMime, buf) {
  const attempt = (parents) =>
    d.files.create({
      supportsAllDrives: true,
      fields: FIELDS,
      requestBody: { name, mimeType: targetMime, ...(parents ? { parents } : {}) },
      media: { mimeType: mediaMime, body: toStream(buf) },
    });
  try {
    return (await attempt(meta.parents)).data;
  } catch (err) {
    // Sin permiso en la carpeta original (ej. compartido conmigo): va a la raíz de tu unidad.
    const status = Number(err?.status || err?.code);
    if (status !== 403 && status !== 404) throw err;
    return (await attempt(null)).data;
  }
}

// ── Listado ──────────────────────────────────────────────────────────
driveRouter.get(
  "/files",
  handle(async (req, res) => {
    const scope = ["mine", "shared", "recent"].includes(req.query.scope) ? req.query.scope : "mine";
    const folder = typeof req.query.folder === "string" && ID_RE.test(req.query.folder) ? req.query.folder : "root";
    const q = typeof req.query.q === "string" ? req.query.q.trim().slice(0, 100) : "";
    const pageToken =
      typeof req.query.pageToken === "string" && req.query.pageToken.length <= 2048 ? req.query.pageToken : undefined;

    const types = [...SUPPORTED, ...(scope === "mine" && !q ? [MIME.FOLDER] : [])];
    const parts = ["trashed = false", `(${types.map((m) => `mimeType = '${m}'`).join(" or ")})`];
    if (q) parts.push(`name contains '${escapeQ(q)}'`);
    else if (scope === "mine") parts.push(`'${folder}' in parents`);
    if (scope === "shared") parts.push("sharedWithMe = true");

    const { data } = await driveOf(req).files.list({
      q: parts.join(" and "),
      pageSize: 50,
      pageToken,
      orderBy: scope === "recent" ? "viewedByMeTime desc" : "folder,modifiedTime desc",
      fields: `nextPageToken,files(${FIELDS})`,
      corpora: q ? "allDrives" : "user",
      includeItemsFromAllDrives: true,
      supportsAllDrives: true,
    });
    res.json({ files: (data.files || []).map(pickFile), nextPageToken: data.nextPageToken || null });
  }, "Drive list")
);

driveRouter.get(
  "/files/:id",
  handle(async (req, res) => {
    res.json({ file: pickFile(await getMeta(driveOf(req), req.params.id)) });
  }, "Drive meta")
);

// ── Word / Google Docs ───────────────────────────────────────────────
driveRouter.get(
  "/files/:id/doc",
  handle(async (req, res) => {
    const d = driveOf(req);
    const meta = await getMeta(d, req.params.id, "doc");
    const buf =
      meta.mimeType === MIME.GDOC
        ? await exportAs(d, meta.id, MIME.HTML)
        : await withConverted(d, meta, MIME.GDOC, (tmp) => exportAs(d, tmp, MIME.HTML));
    res.json({ file: pickFile(meta), html: buf.toString("utf8") });
  }, "Drive doc read")
);

driveRouter.post(
  "/files/:id/doc",
  express.json({ limit: "10mb" }),
  handle(async (req, res) => {
    const d = driveOf(req);
    const meta = await getMeta(d, req.params.id, "doc");
    const { mode, name } = parseSave(req.body, meta);
    const html = req.body.html;
    if (typeof html !== "string" || !html.length || html.length > 9_000_000) throw new HttpError(400, "doc/bad-html");
    const htmlBuf = Buffer.from(html, "utf8");

    let saved;
    if (meta.mimeType === MIME.GDOC) {
      saved =
        mode === "overwrite"
          ? await overwrite(d, meta, MIME.HTML, htmlBuf)
          : await createCopy(d, meta, name, MIME.GDOC, MIME.HTML, htmlBuf);
    } else {
      const docx = await withHtmlDoc(d, html, (tmp) => exportAs(d, tmp, MIME.DOCX));
      saved =
        mode === "overwrite"
          ? await overwrite(d, meta, MIME.DOCX, docx)
          : await createCopy(d, meta, name, MIME.DOCX, MIME.DOCX, docx);
    }
    res.json({ file: pickFile(saved) });
  }, "Drive doc save")
);

// ── Excel / Google Sheets ────────────────────────────────────────────
async function loadWorkbook(d, meta) {
  const buf = meta.mimeType === MIME.GSHEET ? await exportAs(d, meta.id, MIME.XLSX) : await download(d, meta);
  const wb = new ExcelJS.Workbook();
  try {
    await wb.xlsx.load(buf);
  } catch {
    throw new HttpError(422, "sheet/unreadable");
  }
  return wb;
}

function serializeSheet(ws) {
  const rowCount = Math.min(ws.rowCount, MAX_ROWS);
  const colCount = Math.min(ws.columnCount, MAX_COLS);
  const rows = [];
  const formulas = {};
  for (let r = 1; r <= rowCount; r++) {
    const row = ws.getRow(r);
    const out = [];
    for (let c = 1; c <= colCount; c++) {
      const cell = row.getCell(c);
      let text = "";
      try {
        text = cell.text ?? "";
      } catch {
        text = "";
      }
      out.push(String(text).slice(0, 2000));
      let f;
      try {
        f = cell.formula;
      } catch {
        f = undefined;
      }
      if (typeof f === "string" && f) formulas[`${r - 1}:${c - 1}`] = `=${f}`;
    }
    rows.push(out);
  }
  return { name: ws.name, rows, formulas, truncated: ws.rowCount > MAX_ROWS || ws.columnCount > MAX_COLS };
}

const colName = (c) => {
  let n = c + 1;
  let s = "";
  while (n > 0) {
    const m = (n - 1) % 26;
    s = String.fromCharCode(65 + m) + s;
    n = Math.floor((n - 1) / 26);
  }
  return s;
};

function parseChanges(raw, sheetCount, mode) {
  if (!Array.isArray(raw) || raw.length > 5000) throw new HttpError(400, "sheet/bad-changes");
  // "Guardar como nuevo" sin cambios es una copia; sobrescribir sin cambios no tiene sentido.
  if (raw.length === 0 && mode === "overwrite") throw new HttpError(400, "sheet/no-changes");
  return raw.map((ch) => {
    const ok =
      ch &&
      typeof ch === "object" &&
      Number.isInteger(ch.s) && ch.s >= 0 && ch.s < sheetCount &&
      Number.isInteger(ch.r) && ch.r >= 0 && ch.r < MAX_ROWS &&
      Number.isInteger(ch.c) && ch.c >= 0 && ch.c < MAX_COLS &&
      typeof ch.v === "string" && ch.v.length <= 32767;
    if (!ok) throw new HttpError(400, "sheet/bad-changes");
    return { s: ch.s, r: ch.r, c: ch.c, v: ch.v };
  });
}

function cellValue(v) {
  if (v === "") return null;
  if (v.startsWith("=") && v.length > 1) return { formula: v.slice(1) };
  if (/^-?\d{1,15}(\.\d{1,10})?$/.test(v)) return Number(v);
  return v;
}

driveRouter.get(
  "/files/:id/sheet",
  handle(async (req, res) => {
    const d = driveOf(req);
    const meta = await getMeta(d, req.params.id, "sheet");
    const wb = await loadWorkbook(d, meta);
    res.json({ file: pickFile(meta), sheets: wb.worksheets.slice(0, MAX_SHEETS).map(serializeSheet) });
  }, "Drive sheet read")
);

driveRouter.post(
  "/files/:id/sheet",
  express.json({ limit: "2mb" }),
  handle(async (req, res) => {
    const d = driveOf(req);
    const meta = await getMeta(d, req.params.id, "sheet");
    const { mode, name } = parseSave(req.body, meta);
    const wb = await loadWorkbook(d, meta);
    const sheets = wb.worksheets.slice(0, MAX_SHEETS);
    const changes = parseChanges(req.body.changes, sheets.length, mode);

    let saved;
    if (meta.mimeType === MIME.GSHEET && mode === "overwrite") {
      // Google Sheets nativo: se escribe celda por celda con la API de Sheets (conserva todo lo demás).
      const sheetsApi = google.sheets({ version: "v4", auth: req.google });
      await sheetsApi.spreadsheets.values.batchUpdate({
        spreadsheetId: meta.id,
        requestBody: {
          valueInputOption: "USER_ENTERED",
          data: changes.map((ch) => ({
            range: `'${sheets[ch.s].name.replace(/'/g, "''")}'!${colName(ch.c)}${ch.r + 1}`,
            values: [[ch.v]],
          })),
        },
      });
      saved = (await d.files.get({ fileId: meta.id, fields: FIELDS, supportsAllDrives: true })).data;
    } else {
      for (const ch of changes) sheets[ch.s].getRow(ch.r + 1).getCell(ch.c + 1).value = cellValue(ch.v);
      const out = Buffer.from(await wb.xlsx.writeBuffer());
      if (mode === "overwrite") saved = await overwrite(d, meta, MIME.XLSX, out);
      else saved = await createCopy(d, meta, name, meta.mimeType === MIME.GSHEET ? MIME.GSHEET : MIME.XLSX, MIME.XLSX, out);
    }
    res.json({ file: pickFile(saved) });
  }, "Drive sheet save")
);

// ── PDF ──────────────────────────────────────────────────────────────
async function loadPdf(buf) {
  try {
    return await PDFDocument.load(buf, { updateMetadata: false });
  } catch (err) {
    if (/encrypt/i.test(String(err?.message))) throw new HttpError(422, "pdf/encrypted");
    throw new HttpError(422, "pdf/unreadable");
  }
}

// Bytes crudos para el visor (pdf.js en el front). Nunca inline: se descarga como binario.
driveRouter.get(
  "/files/:id/raw",
  handle(async (req, res) => {
    const d = driveOf(req);
    const meta = await getMeta(d, req.params.id, "pdf");
    const buf = await download(d, meta);
    res.set({ "Content-Type": "application/octet-stream", "Content-Disposition": "attachment" }).send(buf);
  }, "Drive pdf raw")
);

driveRouter.get(
  "/files/:id/pdf",
  handle(async (req, res) => {
    const d = driveOf(req);
    const meta = await getMeta(d, req.params.id, "pdf");
    const doc = await loadPdf(await download(d, meta));
    const fields = [];
    for (const f of doc.getForm().getFields().slice(0, 300)) {
      if (f instanceof PDFTextField) fields.push({ name: f.getName(), type: "text", value: f.getText() || "" });
      else if (f instanceof PDFCheckBox) fields.push({ name: f.getName(), type: "check", value: f.isChecked() });
    }
    res.json({ file: pickFile(meta), pageCount: doc.getPageCount(), fields });
  }, "Drive pdf info")
);

const isFrac = (n) => typeof n === "number" && Number.isFinite(n) && n >= 0 && n <= 1;

function parsePdfOps(ops, pageCount) {
  if (!ops || typeof ops !== "object") throw new HttpError(400, "pdf/bad-ops");
  const bad = () => new HttpError(400, "pdf/bad-ops");
  const page = (p) => Number.isInteger(p) && p >= 0 && p < pageCount;

  const texts = Array.isArray(ops.texts) ? ops.texts : [];
  const rotate = Array.isArray(ops.rotate) ? ops.rotate : [];
  const remove = Array.isArray(ops.remove) ? ops.remove : [];
  const fields = ops.fields && typeof ops.fields === "object" && !Array.isArray(ops.fields) ? ops.fields : {};
  if (texts.length > 500 || rotate.length > pageCount || remove.length > pageCount) throw bad();

  const cleanTexts = texts.map((t) => {
    if (!t || !page(t.page) || !isFrac(t.x) || !isFrac(t.y)) throw bad();
    if (typeof t.size !== "number" || t.size < 6 || t.size > 72) throw bad();
    if (typeof t.text !== "string" || t.text.length > 500) throw bad();
    return { page: t.page, x: t.x, y: t.y, size: t.size, text: t.text.replace(/\r/g, "") };
  });
  const cleanRotate = rotate.map((r) => {
    if (!r || !page(r.page) || ![90, 180, 270].includes(r.deg)) throw bad();
    return { page: r.page, deg: r.deg };
  });
  const cleanRemove = [...new Set(remove)];
  if (!cleanRemove.every(page)) throw bad();
  if (cleanRemove.length >= pageCount) throw new HttpError(400, "pdf/no-pages-left");

  const entries = Object.keys(fields).slice(0, 301);
  if (entries.length > 300) throw bad();
  const cleanFields = new Map();
  for (const k of entries) {
    const v = fields[k];
    if (typeof v === "string" ? v.length > 2000 : typeof v !== "boolean") throw bad();
    cleanFields.set(String(k), v);
  }
  return { texts: cleanTexts, rotate: cleanRotate, remove: cleanRemove, fields: cleanFields };
}

// Convierte la posición en pantalla (0–1, desde arriba a la izquierda) a coordenadas PDF,
// teniendo en cuenta si la página ya venía rotada.
function placeText(pageObj, t) {
  const { width: w, height: h } = pageObj.getSize();
  const rot = ((pageObj.getRotation().angle % 360) + 360) % 360;
  const dispH = rot % 180 === 0 ? h : w;
  const fx = t.x;
  const fy = Math.min(1, t.y + (t.size * 0.82) / dispH);
  switch (rot) {
    case 90:
      return { x: fy * w, y: fx * h, rot };
    case 180:
      return { x: w - fx * w, y: fy * h, rot };
    case 270:
      return { x: w - fy * w, y: h - fx * h, rot };
    default:
      return { x: fx * w, y: h - fy * h, rot: 0 };
  }
}

driveRouter.post(
  "/files/:id/pdf",
  express.json({ limit: "1mb" }),
  handle(async (req, res) => {
    const d = driveOf(req);
    const meta = await getMeta(d, req.params.id, "pdf");
    const { mode, name } = parseSave(req.body, meta);
    const doc = await loadPdf(await download(d, meta));
    const pages = doc.getPages();
    const ops = parsePdfOps(req.body.ops, pages.length);

    if (ops.fields.size) {
      const byName = new Map(doc.getForm().getFields().map((f) => [f.getName(), f]));
      for (const [k, v] of ops.fields) {
        const f = byName.get(k);
        try {
          if (f instanceof PDFTextField && typeof v === "string") f.setText(v);
          else if (f instanceof PDFCheckBox && typeof v === "boolean") (v ? f.check() : f.uncheck());
        } catch {
          throw new HttpError(400, "pdf/field-value");
        }
      }
    }

    if (ops.texts.length) {
      // Fuente estándar del PDF (no requiere embeber archivos). Solo admite caracteres latinos (WinAnsi).
      const font = await doc.embedFont(StandardFonts.Helvetica);
      for (const t of ops.texts) {
        const lines = t.text.split("\n");
        try {
          lines.forEach((l) => font.encodeText(l));
        } catch {
          throw new HttpError(400, "pdf/unsupported-char");
        }
        const p = placeText(pages[t.page], t);
        pages[t.page].drawText(t.text, {
          x: p.x,
          y: p.y,
          size: t.size,
          font,
          lineHeight: t.size * 1.2,
          color: rgb(0.04, 0.08, 0.13),
          rotate: degrees(p.rot),
        });
      }
    }

    for (const r of ops.rotate) {
      const pg = pages[r.page];
      pg.setRotation(degrees((pg.getRotation().angle + r.deg) % 360));
    }
    for (const i of ops.remove.sort((a, b) => b - a)) doc.removePage(i);

    const out = Buffer.from(await doc.save());
    const saved = mode === "overwrite" ? await overwrite(d, meta, MIME.PDF, out) : await createCopy(d, meta, name, MIME.PDF, MIME.PDF, out);
    res.json({ file: pickFile(saved) });
  }, "Drive pdf save")
);

// ── Exportar ─────────────────────────────────────────────────────────
function contentDisposition(filename) {
  const ascii = filename.replace(/[^\w .()-]/g, "_");
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(filename)}`;
}

driveRouter.get(
  "/files/:id/export",
  handle(async (req, res) => {
    const d = driveOf(req);
    const meta = await getMeta(d, req.params.id);
    const kind = KIND[meta.mimeType];
    const format = typeof req.query.format === "string" ? req.query.format : "";
    const target = Object.prototype.hasOwnProperty.call(EXPORTS[kind], format) ? EXPORTS[kind][format] : null;
    if (!target) throw new HttpError(400, "export/bad-format");

    let buf;
    if (meta.mimeType === target) buf = await download(d, meta);
    else if (NATIVE.has(meta.mimeType)) buf = await exportAs(d, meta.id, target);
    else buf = await withConverted(d, meta, kind === "doc" ? MIME.GDOC : MIME.GSHEET, (tmp) => exportAs(d, tmp, target));

    const base = cleanName(meta.name).replace(/\.(docx|xlsx|pdf)$/i, "") || "archivo";
    res
      .set({ "Content-Type": target, "Content-Disposition": contentDisposition(`${base}.${EXT[target]}`) })
      .send(buf);
  }, "Drive export")
);

module.exports = driveRouter;