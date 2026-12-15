
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(cors({
  origin: process.env.FRONTEND_ORIGIN
}));

app.use(rateLimit({
  windowMs: 60000,
  limit: 20
}));

const allowedHosts = (
  process.env.ALLOWED_HOSTS || "example.com,example.org"
).split(",").map(x => x.trim().toLowerCase());

function isAllowed(url) {
  return url.protocol === "https:" &&
    !url.port &&
    allowedHosts.includes(url.hostname.toLowerCase());
}

app.get("/", (req, res) => {
  res.send("Servidor proxy funcionando");
});

app.get("/proxy", async (req, res) => {
  try {
    if (typeof req.query.url !== "string") {
      return res.status(400).send("Falta la dirección");
    }

    let target = new URL(req.query.url);

    for (let i = 0; i < 4; i++) {
      if (!isAllowed(target)) {
        return res.status(403).send("Dominio no autorizado");
      }

      const response = await fetch(target.href, {
        redirect: "manual",
        signal: AbortSignal.timeout(12000),
        headers: { Accept: "text/html" }
      });

      if ([301, 302, 303, 307, 308].includes(response.status)) {
        const location = response.headers.get("location");
        if (!location) break;
        target = new URL(location, target);
        continue;
      }

      if (!response.ok) {
        return res.status(502).send("Error del sitio");
      }

      const type = response.headers.get("content-type") || "";

      if (!type.includes("text/html")) {
        return res.status(415).send("Solo se permite HTML");
      }

      const html = await response.text();

      if (Buffer.byteLength(html, "utf8") > 2000000) {
        return res.status(413).send("Página demasiado grande");
      }

      const safeHTML = html
        .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, "")
        .replace(/\s+on[a-z]+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, "")
        .replace(/<meta[^>]+http-equiv\s*=\s*["']?refresh[^>]*>/gi, "");

      res.set({
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy":
          "default-src 'none'; img-src https: data:; style-src 'unsafe-inline' https:; font-src https:; script-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store"
      });

      return res.send(safeHTML);
    }

    return res.status(403).send("Redirección no permitida");

  } catch (error) {
    return res.status(400).send("No se pudo procesar la dirección");
  }
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log("Servidor activo en puerto " + PORT);
});
