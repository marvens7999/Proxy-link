import express from "express";
import dns from "node:dns/promises";
import net from "node:net";

const app = express();

const PORT = process.env.PORT || 10000;
const TIMEOUT = 20000;
const MAX_SIZE = 15 * 1024 * 1024;
const MAX_REDIRECTS = 5;

app.disable("x-powered-by");

/* ---------------------------
   Security helpers
---------------------------- */

function isPrivateIPv4(ip) {
  const parts = ip.split(".").map(Number);

  if (parts.length !== 4 || parts.some(Number.isNaN)) {
    return true;
  }

  const [a, b] = parts;

  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168)
  );
}

function isPrivateIPv6(ip) {
  const value = ip.toLowerCase();

  return (
    value === "::" ||
    value === "::1" ||
    value.startsWith("fc") ||
    value.startsWith("fd") ||
    value.startsWith("fe80:")
  );
}

async function validateURL(input) {
  let url;

  try {
    url = new URL(input);
  } catch {
    throw new Error("Invalid URL.");
  }

  if (!["http:", "https:"].includes(url.protocol)) {
    throw new Error("Only HTTP and HTTPS URLs are supported.");
  }

  if (url.username || url.password) {
    throw new Error("URLs containing credentials are blocked.");
  }

  const hostname = url.hostname
    .replace(/^\[/, "")
    .replace(/\]$/, "")
    .toLowerCase();

  if (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal")
  ) {
    throw new Error("Private/local addresses are blocked.");
  }

  /* Direct IP address */
  if (net.isIP(hostname)) {
    if (
      (net.isIPv4(hostname) && isPrivateIPv4(hostname)) ||
      (net.isIPv6(hostname) && isPrivateIPv6(hostname))
    ) {
      throw new Error("Private-network addresses are blocked.");
    }

    return url;
  }

  /* Resolve hostname before requesting it */
  const records = await dns.lookup(hostname, {
    all: true
  });

  if (!records.length) {
    throw new Error("Could not resolve hostname.");
  }

  for (const record of records) {
    if (
      (record.family === 4 && isPrivateIPv4(record.address)) ||
      (record.family === 6 && isPrivateIPv6(record.address))
    ) {
      throw new Error(
        "Target resolves to a private network."
      );
    }
  }

  return url;
}

/* ---------------------------
   Proxy URL
---------------------------- */

function makeProxyURL(target, backend) {
  return (
    backend.origin +
    "/proxy?url=" +
    encodeURIComponent(target)
  );
}

/* ---------------------------
   Rewrite HTML
---------------------------- */

function rewriteHTML(html, targetURL, backend) {
  const target = new URL(targetURL);

  /*
    Rewrite:
      href
      src
      action
      poster
      data-src
  */

  html = html.replace(
    /\b(href|src|action|poster|data-src)\s*=\s*(["'])(.*?)\2/gi,
    (original, attribute, quote, value) => {
      const clean = value.trim();

      if (
        !clean ||
        clean.startsWith("#") ||
        clean.startsWith("data:") ||
        clean.startsWith("blob:") ||
        clean.startsWith("javascript:")
      ) {
        return original;
      }

      try {
        const absolute =
          new URL(clean, target).href;

        if (!/^https?:\/\//i.test(absolute)) {
          return original;
        }

        return (
          attribute +
          "=" +
          quote +
          makeProxyURL(absolute, backend) +
          quote
        );
      } catch {
        return original;
      }
    }
  );

  /*
    Rewrite CSS url(...)
  */

  html = html.replace(
    /url\(\s*(["']?)(.*?)\1\s*\)/gi,
    (original, quote, value) => {
      const clean = value.trim();

      if (
        !clean ||
        clean.startsWith("data:") ||
        clean.startsWith("blob:") ||
        clean.startsWith("#")
      ) {
        return original;
      }

      try {
        const absolute =
          new URL(clean, target).href;

        if (!/^https?:\/\//i.test(absolute)) {
          return original;
        }

        return `url("${makeProxyURL(
          absolute,
          backend
        )}")`;
      } catch {
        return original;
      }
    }
  );

  /*
    Navigation bridge
  */

  const bridge = `
<script>
(() => {
  const BACKEND = ${JSON.stringify(
    backend.origin
  )};

  const TARGET = ${JSON.stringify(
    target.href
  )};

  window.__ENTER_PROXY__ = {
    backend: BACKEND,
    target: TARGET
  };

  document.addEventListener(
    "click",
    event => {
      const link =
        event.target.closest?.("a[href]");

      if (!link) return;

      const href =
        link.getAttribute("href");

      if (
        !href ||
        href.startsWith("#") ||
        href.startsWith("javascript:")
      ) {
        return;
      }

      try {
        const targetURL =
          new URL(href, TARGET);

        if (
          !/^https?:$/.test(
            targetURL.protocol
          )
        ) {
          return;
        }

        event.preventDefault();

        window.location.href =
          BACKEND +
          "/proxy?url=" +
          encodeURIComponent(
            targetURL.href
          );
      } catch {}
    },
    true
  );
})();
</script>
`;

  if (/<\/body>/i.test(html)) {
    return html.replace(
      /<\/body>/i,
      bridge + "</body>"
    );
  }

  return html + bridge;
}

/* ---------------------------
   Safe fetch + redirects
---------------------------- */

async function fetchTarget(startURL) {
  let current =
    await validateURL(startURL);

  for (
    let redirects = 0;
    redirects <= MAX_REDIRECTS;
    redirects++
  ) {
    const controller =
      new AbortController();

    const timer = setTimeout(
      () => controller.abort(),
      TIMEOUT
    );

    let response;

    try {
      response = await fetch(
        current.href,
        {
          method: "GET",
          redirect: "manual",
          signal: controller.signal,

          headers: {
            "User-Agent":
              "Mozilla/5.0 (compatible; ENTER-Proxy/1.0)",

            "Accept":
              "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",

            "Accept-Language":
              "en-US,en;q=0.9"
          }
        }
      );
    } finally {
      clearTimeout(timer);
    }

    if (
      [301, 302, 303, 307, 308]
        .includes(response.status)
    ) {
      const location =
        response.headers.get(
          "location"
        );

      if (!location) {
        return {
          response,
          finalURL: current.href
        };
      }

      const next =
        new URL(
          location,
          current
        ).href;

      current =
        await validateURL(next);

      continue;
    }

    return {
      response,
      finalURL: current.href
    };
  }

  throw new Error(
    "Too many redirects."
  );
}

/* ---------------------------
   Health check
---------------------------- */

app.get("/health", (_req, res) => {
  res.json({
    ok: true,
    service: "ENTER Proxy",
    timestamp:
      new Date().toISOString()
  });
});

/* ---------------------------
   Proxy endpoint
---------------------------- */

app.get("/proxy", async (req, res) => {
  const target = req.query.url;

  if (
    typeof target !== "string" ||
    !target.trim()
  ) {
    return res.status(400).json({
      error:
        "Missing ?url= parameter."
    });
  }

  try {
    const backend =
      new URL(
        `${req.protocol}://${req.get("host")}`
      );

    const {
      response,
      finalURL
    } = await fetchTarget(target);

    const contentType =
      response.headers.get(
        "content-type"
      ) || "";

    const data =
      await response.arrayBuffer();

    const buffer =
      Buffer.from(data);

    if (
      buffer.length >
      MAX_SIZE
    ) {
      return res.status(413).json({
        error:
          "Response exceeds the proxy size limit."
      });
    }

    res.status(response.status);

    const allowedHeaders = [
      "content-type",
      "content-language",
      "etag",
      "last-modified",
      "expires",
      "cache-control"
    ];

    for (const header of allowedHeaders) {
      const value =
        response.headers.get(header);

      if (value) {
        res.set(header, value);
      }
    }

    /*
      HTML gets rewritten so links
      continue through ENTER.
    */

    if (
      contentType.includes(
        "text/html"
      )
    ) {
      const html =
        buffer.toString("utf8");

      const rewritten =
        rewriteHTML(
          html,
          finalURL,
          backend
        );

      res.set(
        "content-type",
        "text/html; charset=utf-8"
      );

      res.set(
        "cache-control",
        "no-store"
      );

      return res.send(
        rewritten
      );
    }

    return res.send(buffer);

  } catch (error) {
    console.error(
      "Proxy error:",
      error
    );

    return res.status(502).json({
      error:
        error?.name === "AbortError"
          ? "Target request timed out."
          : error?.message ||
            "Proxy request failed."
    });
  }
});

/* ---------------------------
   Start server
---------------------------- */

app.listen(
  PORT,
  "0.0.0.0",
  () => {
    console.log(
      `ENTER Proxy listening on port ${PORT}`
    );
  }
);
