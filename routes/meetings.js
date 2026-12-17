// Reuniones agendadas (Google Calendar, solo lectura). Lo que viene de las invitaciones de Gmail
// aparece acá como evento: es la fuente más confiable.
const express = require("express");
const { google } = require("googleapis");
const { requireGoogle, sendGoogleError } = require("../lib/google");

const meetingRouter = express.Router();
meetingRouter.use(requireGoogle);

const ENTITIES = { "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&#39;": "'", "&nbsp;": " " };

// La descripción de Calendar trae HTML de quien te invitó: se pasa a texto plano.
function toText(html) {
  return String(html || "")
    .slice(0, 20000)
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|li|h[1-6])>/gi, "\n")
    .replace(/<[^>]*>/g, "")
    .replace(/&(amp|lt|gt|quot|#39|nbsp);/g, (m) => ENTITIES[m])
    .replace(/\n{3,}/g, "\n\n")
    .trim()
    .slice(0, 5000);
}

// Solo links https (nada de javascript: ni data: en un href que arma otra persona).
function safeUrl(u, hosts) {
  try {
    const url = new URL(String(u));
    if (url.protocol !== "https:") return null;
    if (hosts && !hosts.some((h) => url.hostname === h || url.hostname.endsWith(`.${h}`))) return null;
    return url.href;
  } catch {
    return null;
  }
}

const when = (t) => (t?.dateTime ? { at: t.dateTime, allDay: false } : t?.date ? { at: t.date, allDay: true } : null);

function toMeeting(ev) {
  const video = (ev.conferenceData?.entryPoints || []).find((e) => e.entryPointType === "video");
  const self = (ev.attendees || []).find((a) => a.self);
  return {
    id: String(ev.id),
    title: String(ev.summary || "Sin título").slice(0, 300),
    start: when(ev.start),
    end: when(ev.end),
    location: String(ev.location || "").slice(0, 300),
    description: toText(ev.description),
    joinUrl: safeUrl(ev.hangoutLink) || safeUrl(video?.uri),
    calendarUrl: safeUrl(ev.htmlLink, ["google.com"]),
    organizer: ev.organizer ? { email: ev.organizer.email || "", name: ev.organizer.displayName || "" } : null,
    myStatus: self?.responseStatus || null,
    attendees: (ev.attendees || []).slice(0, 100).map((a) => ({
      email: String(a.email || ""),
      name: String(a.displayName || "").slice(0, 120),
      status: a.responseStatus || "needsAction",
      organizer: Boolean(a.organizer),
      self: Boolean(a.self),
    })),
  };
}

meetingRouter.get("/", async (req, res) => {
  const days = Math.min(Math.max(parseInt(req.query.days, 10) || 30, 1), 90);
  const now = Date.now();
  try {
    const cal = google.calendar({ version: "v3", auth: req.google });
    const { data } = await cal.events.list({
      calendarId: "primary",
      timeMin: new Date(now - 3 * 60 * 60 * 1000).toISOString(),
      timeMax: new Date(now + days * 24 * 60 * 60 * 1000).toISOString(),
      singleEvents: true,
      orderBy: "startTime",
      maxResults: 250,
      fields:
        "items(id,status,eventType,summary,description,location,start,end,hangoutLink,htmlLink,conferenceData(entryPoints(entryPointType,uri)),organizer(email,displayName),attendees(email,displayName,responseStatus,organizer,self))",
    });
    const meetings = (data.items || [])
      .filter((ev) => ev.status !== "cancelled")
      // Todo lo que tengas agendado en tu calendario principal (con o sin invitados y con o sin Meet).
      // Solo se descartan los bloques automáticos de Calendar que no son eventos.
      .filter((ev) => !["workingLocation", "outOfOffice", "focusTime"].includes(ev.eventType))
      .map(toMeeting)
      .filter((m) => m.start && m.end && new Date(m.end.at).getTime() > now - 60 * 60 * 1000);
    res.set("Cache-Control", "no-store").json({ meetings });
  } catch (err) {
    sendGoogleError(res, err, "Calendar", req);
  }
});

module.exports = meetingRouter;