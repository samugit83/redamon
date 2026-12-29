// Skiffpost for developers: documentation, a small console and the JSON API.
const crypto = require("crypto");
const path = require("path");
const ejs = require("ejs");
const express = require("express");
const { hitLog, countCall } = require("./lib/hitlog");
const { connect } = require("./lib/data");
const { pages, routes } = require("./lib/content");
const description = require("./lib/openapi");

const TOKEN = process.env.SITE_TOKEN;
const app = express();
const sessions = new Set();
const webhooks = new Map([["wh_1", "order.created"], ["wh_2", "parcel.delivered"], ["wh_3", "return.received"]]);
let db;

app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.set("query parser", "extended");
app.use(hitLog);
app.use("/static", express.static(path.join(__dirname, "static"), { redirect: false }));

const text = (value) => (typeof value === "string" ? value : "");
const wrap = (view) => (req, res, next) => Promise.resolve(view(req, res, next)).catch(next);
const show = (res, title, lines, status = 200) => res.status(status).render("text", { title, lines });
const form = (req) => new URLSearchParams(req.rawBody);

function cookie(req, name) {
  const found = (req.headers.cookie || "").split(/;\s*/).find((c) => c.startsWith(name + "="));
  return found ? found.slice(name.length + 1) : "";
}

function signedIn(req) {
  return req.headers.authorization === `Bearer ${TOKEN}` || sessions.has(cookie(req, "sp_session"));
}

const members = (req, res, next) => (signedIn(req) ? next() : res.redirect("/login"));
const withKey = (req, res, next) => (signedIn(req) ? next() : res.status(401).json({ error: "This call needs your key." }));

function json(req, res, next) {
  try {
    req.body = JSON.parse(req.rawBody);
  } catch {
    return res.status(400).json({ error: "The body is not JSON." });
  }
  if (!req.body || typeof req.body !== "object" || Array.isArray(req.body)) {
    return res.status(400).json({ error: "Send a JSON object." });
  }
  return next();
}

const plain = { projection: { _id: 0 }, maxTimeMS: 5000 };

// ---- lookups ---------------------------------------------------------------

app.get("/depots", (req, res) => res.render("finder", {
  title: "Depots", lead: "Every town on the sound has at least one.", label: "Town", name: "city", value: "Norvik", call: "/api/v1/depots/search",
}));

app.post("/api/v1/depots/search", json, wrap(async (req, res) => {
  const { city } = req.body;
  if (city === undefined) return res.status(400).json({ error: "Name a city." });
  let depots = [];
  try {
    depots = await db.collection("depots").find({ city }, plain).limit(50).toArray();
  } catch (error) {
    console.error(error.message);
  }
  return res.json({ count: depots.length, results: depots });
}));

app.get("/carriers", (req, res) => res.render("finder", {
  title: "Carriers", lead: "Who drives, sails or cycles your parcels.", label: "Town", name: "city", value: "Norvik", call: "/api/v1/carriers/search",
}));

app.post("/api/v1/carriers/search", json, wrap(async (req, res) => {
  const { city } = req.body;
  if (typeof city !== "string") return res.status(400).json({ error: "Name a city." });
  const carriers = await db.collection("carriers").find({ city: { $eq: city } }, plain).limit(50).toArray();
  return res.json({ count: carriers.length, results: carriers });
}));

app.get("/packaging", (req, res) => res.render("groups", {
  title: "Packaging", lead: "Boxes and bags you can order with your labels.", link: "/packaging/by-material?material=", groups: ["card", "paper", "plastic", "pulp"],
}));

app.get("/packaging/by-material", wrap(async (req, res) => {
  const material = req.query.material || "card";
  try {
    const items = await db.collection("packaging").find({ material }, plain).limit(50).toArray();
    res.render("items", { title: "Packaging", back: "/packaging", items });
  } catch (error) {
    show(res, "Packaging", ["The list could not be read from the database.", `${error.name}: ${error.message}`], 500);
  }
}));

app.get("/labels", (req, res) => res.render("groups", {
  title: "Label rolls", lead: "For thermal and ink printers.", link: "/labels/by-finish?finish=", groups: ["matt", "gloss", "coated"],
}));

app.get("/labels/by-finish", wrap(async (req, res) => {
  const finish = text(req.query.finish);
  const items = await db.collection("labels").find({ finish: { $eq: finish } }, plain).limit(50).toArray();
  res.render("items", { title: "Label rolls", back: "/labels", items });
}));

// ---- shop decorations ------------------------------------------------------

app.get("/banners", (req, res) => res.render("samples", {
  title: "Banners", lead: "A strip for the top of your shop. Open one and change the words in the address bar.", link: "/banners/preview?text=",
  samples: ["Back on Monday", "Free delivery this week", "New in Torrin"],
}));

app.get("/banners/preview", wrap(async (req, res) => {
  const strip = ejs.render(`<div class="strip">${text(req.query.text)}</div>`, { shop: "Your shop" });
  res.render("preview", { title: "Banner", back: "/banners", html: strip });
}));

app.get("/badges", (req, res) => res.render("samples", {
  title: "Badges", lead: "A round mark for a product picture. Open one and change the words in the address bar.", link: "/badges/preview?text=",
  samples: ["New", "Last pieces", "Made in Norvik"],
}));

app.get("/badges/preview", wrap(async (req, res) => {
  const badge = ejs.render('<div class="badge"><%= words %></div>', { words: text(req.query.text) });
  res.render("preview", { title: "Badge", back: "/badges", html: badge });
}));

// ---- endpoints and routes --------------------------------------------------

app.get("/endpoints", (req, res) => res.render("finder", {
  title: "Try your endpoint", lead: "We send a sample event and show you what came back.", label: "Endpoint", name: "target",
  value: "http://hooks.skiffpost.test/status", call: "/api/v1/endpoints/try",
}));

app.post("/api/v1/endpoints/try", json, wrap(async (req, res) => {
  const target = text(req.body.target);
  if (!target) return res.status(400).json({ error: "Name a target." });
  try {
    const answer = await fetch(target, {
      headers: { "User-Agent": "Skiffpost-Events/2.6", "X-Event": "sample" }, signal: AbortSignal.timeout(5000),
    });
    let body = "";
    const decoder = new TextDecoder();
    for await (const chunk of answer.body || []) {
      body += decoder.decode(chunk, { stream: true });
      if (body.length > 65536) break;
    }
    return res.json({ delivered: true, status: answer.status, type: answer.headers.get("content-type"), body: body.slice(0, 1500) });
  } catch (error) {
    return res.json({ delivered: false, reason: (error.cause && error.cause.code) || error.name });
  }
}));

app.get("/routes", (req, res) => res.render("finder", {
  title: "Route stops", lead: "Enter a route code to see where a parcel stops.", label: "Route", name: "target", value: "NVK-OST", call: "/api/v1/routes/lookup",
}));

app.post("/api/v1/routes/lookup", json, (req, res) => {
  const target = text(req.body.target);
  if (!Object.hasOwn(routes, target)) return res.status(404).json({ error: "There is no route with this code." });
  return res.json({ route: target, stops: routes[target] });
});

// ---- documentation ---------------------------------------------------------

app.get("/", (req, res) => res.render("home", { title: "Parcels by API" }));
app.get("/docs", (req, res) => res.render("docs", { title: "Documentation" }));
app.get("/guides", (req, res) => res.render("guides", { title: "Guides" }));
app.get("/openapi.json", (req, res) => res.json(description));
app.get("/status", (req, res) => res.render("status", { title: "Status" }));

app.get("/docs/jump", (req, res) => res.redirect(302, text(req.query.page) || "/docs"));

app.get("/guides/jump", (req, res) => {
  const page = text(req.query.page);
  res.redirect(302, page.startsWith("/guides/") && Object.hasOwn(pages, page) ? page : "/guides");
});

for (const [address, [title, lines]] of Object.entries(pages)) {
  app.get(address, (req, res) => show(res, title, lines));
}

app.get("/support", (req, res) => res.render("support", { title: "Support" }));
app.post("/support", (req, res) => show(res, "Support", ["Thank you. Somebody from the platform team writes back today."]));

// ---- account ---------------------------------------------------------------

app.get("/login", (req, res) => res.render("login", { title: "Sign in", failed: false }));
app.post("/login", (req, res) => {
  countCall("login");
  const sent = form(req);
  if (sent.get("email") !== process.env.SITE_USER || sent.get("password") !== process.env.SITE_PASSWORD) {
    return res.status(401).render("login", { title: "Sign in", failed: true });
  }
  const key = crypto.randomBytes(24).toString("hex");
  sessions.add(key);
  res.cookie("sp_session", key, { httpOnly: true, sameSite: "lax" });
  return res.redirect("/console");
});
app.get("/logout", (req, res) => {
  countCall("logout");
  sessions.delete(cookie(req, "sp_session"));
  res.clearCookie("sp_session");
  res.redirect("/");
});
app.get("/password/reset", (req, res) => res.render("reset", { title: "New password" }));
app.post("/password/reset", (req, res) => {
  countCall("password_reset");
  show(res, "New password", ["If the address belongs to an account, we have sent a message to it."]);
});
app.get("/billing/pay", (req, res) => res.render("pay", { title: "Pay an invoice" }));
app.post("/billing/pay", (req, res) => {
  countCall("payment");
  show(res, "Pay an invoice", ["Thank you. The invoice is marked as paid tomorrow."]);
});

app.get("/webhooks", (req, res) => res.render("webhooks", { title: "Webhooks", webhooks: [...webhooks] }));
app.get("/webhooks/delete", (req, res) => {
  countCall("delete");
  webhooks.delete(text(req.query.id));
  res.redirect("/webhooks");
});

app.get("/console", members, (req, res) => res.render("console", { title: "Console" }));
app.get("/console/shipments", members, (req, res) => res.render("finder", {
  title: "Your shipments", lead: "Look up a shipment of your shop.", label: "Reference", name: "reference", value: "SP-10442", call: "/api/v1/shipments/query",
}));
app.get("/console/returns", members, (req, res) => res.render("finder", {
  title: "Your returns", lead: "Look up a return of your shop.", label: "Reference", name: "reference", value: "RT-2210", call: "/api/v1/returns/query",
}));

app.post("/api/v1/shipments/query", withKey, json, wrap(async (req, res) => {
  const reference = String(req.body.reference ?? "");
  try {
    const found = await db.collection("shipments").find({ $where: `this.reference == '${reference}'` }, plain).limit(50).toArray();
    return res.json({ count: found.length, results: found });
  } catch (error) {
    console.error(error.message);
    return res.status(500).json({ error: "The request could not be completed." });
  }
}));

app.post("/api/v1/returns/query", withKey, json, wrap(async (req, res) => {
  const reference = String(req.body.reference ?? "");
  const found = await db.collection("returns").find({ reference: { $eq: reference } }, plain).limit(50).toArray();
  return res.json({ count: found.length, results: found });
}));

// ---- everything else -------------------------------------------------------

app.use((req, res) => (req.path.startsWith("/api/")
  ? res.status(404).json({ error: "There is no such call." })
  : show(res, "Not here", ["This page does not exist. The documentation has a list of everything we publish."], 404)));

app.use((error, req, res, next) => {
  const status = error.status >= 400 && error.status < 500 ? error.status : 500;
  console.error(req.path, error.message);
  if (res.headersSent) return next(error);
  if (req.path.startsWith("/api/")) return res.status(status).json({ error: "The request could not be completed." });
  return show(res, "That did not work", ["We could not show this page. Please try again."], status);
});

connect("mongodb://api-db:27017").then((opened) => {
  db = opened;
  app.listen(80, "0.0.0.0", () => console.log("listening"));
});
