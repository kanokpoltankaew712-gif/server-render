
const http = require("http");
const fs = require("fs");
const path = require("path");

const PORT = Number(process.env.PORT || 8080);
const REQUIRE_ALLOWLIST =
  String(process.env.REQUIRE_ALLOWLIST || "false").toLowerCase() === "true";

const ADMIN_KEY = process.env.ADMIN_KEY || "";
const DISCORD_WEBHOOK_URL = process.env.DISCORD_WEBHOOK_URL || "";

const LOG_FILE = path.join(__dirname, "logs", "verify.jsonl");
const ALLOWLIST_FILE = path.join(__dirname, "allowed_ids.txt");

const MAX_BODY_BYTES = 16 * 1024;
const MAX_MEMORY_LOGS = 100;

const recentLogs = [];

function getClientIp(req) {
  const fwd = req.headers["x-forwarded-for"];

  if (typeof fwd === "string" && fwd.trim()) {
    return fwd.split(",")[0].trim();
  }

  return req.socket?.remoteAddress || "unknown";
}

function isValidDiscordId(id) {
  return typeof id === "string" && /^[0-9]{5,22}$/.test(id);
}

function loadAllowlist() {
  const set = new Set();

  const envIds = (process.env.ALLOWED_IDS || "").split(/[\s,;]+/);

  for (const raw of envIds) {
    const id = raw.trim();
    if (id) set.add(id);
  }

  if (fs.existsSync(ALLOWLIST_FILE)) {
    const lines = fs.readFileSync(ALLOWLIST_FILE, "utf8").split(/\r?\n/);

    for (const line of lines) {
      const clean = line.split("#")[0].trim();
      if (clean) set.add(clean);
    }
  }

  return set;
}

function recordLog(entry) {
  recentLogs.push(entry);

  if (recentLogs.length > MAX_MEMORY_LOGS) {
    recentLogs.shift();
  }

  console.log(JSON.stringify(entry));

  try {
    fs.mkdirSync(path.dirname(LOG_FILE), { recursive: true });

    fs.appendFileSync(
      LOG_FILE,
      JSON.stringify(entry) + "\n",
      "utf8"
    );
  } catch (err) {
    console.error("Failed to write log file:", err.message);
  }
}

async function notifyDiscordWebhook(entry) {
  if (!DISCORD_WEBHOOK_URL) return;

  try {
    const statusLabel = entry.allowed ? "ALLOWED" : "DENIED";

    const thaiTime = new Date(entry.timestamp).toLocaleString(
      "th-TH",
      { timeZone: "Asia/Bangkok" }
    );

    const embed = {
      title: "MenuSense Verification Log",
      color: entry.allowed ? 0x22c55e : 0xef4444,
      fields: [
        {
          name: "Discord ID",
          value: `\`${entry.discord_id}\` (<@${entry.discord_id}>)`,
          inline: false
        },
        {
          name: "Status",
          value: `\`${statusLabel}\` (${entry.reason})`,
          inline: true
        },
        {
          name: "IP",
          value: `\`${entry.ip}\``,
          inline: true
        },
        {
          name: "Time (TH)",
          value: `\`${thaiTime}\``,
          inline: false
        }
      ],
      timestamp: entry.timestamp
    };

    const resp = await fetch(DISCORD_WEBHOOK_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ embeds: [embed] }),
      signal: AbortSignal.timeout(4000)
    });

    if (!resp.ok) {
      console.error("Webhook HTTP error:", resp.status);
    }

  } catch (err) {
    console.error("Webhook notify error:", err.message);
  }
}

function sendJson(res, statusCode, obj) {
  const payload = Buffer.from(JSON.stringify(obj), "utf8");

  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": payload.length
  });

  res.end(payload);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;

    req.on("data", (chunk) => {
      size += chunk.length;

      if (size > MAX_BODY_BYTES) {
        reject(new Error("PAYLOAD_TOO_LARGE"));
        req.destroy();
        return;
      }

      chunks.push(chunk);
    });

    req.on("end", () => {
      try {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve(text ? JSON.parse(text) : {});
      } catch {
        reject(new Error("INVALID_JSON"));
      }
    });

    req.on("error", reject);
  });
}

const server = http.createServer(async (req, res) => {
  const urlPath = (req.url || "/").split("?")[0];

  // =====================================
  // HEALTH CHECK: HEAD (UptimeRobot)
  // =====================================

  if (
    req.method === "HEAD" &&
    (urlPath === "/" || urlPath === "/health")
  ) {
    const payload = Buffer.from(
      JSON.stringify({
        ok: true,
        status: "running"
      }),
      "utf8"
    );

    res.writeHead(200, {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Length": payload.length
    });

    return res.end();
  }

  // =====================================
  // HEALTH CHECK: GET
  // =====================================

  if (
    req.method === "GET" &&
    (urlPath === "/" || urlPath === "/health")
  ) {
    return sendJson(res, 200, {
      ok: true,
      status: "running"
    });
  }

  // =====================================
  // ADMIN LOGS
  // =====================================

  if (req.method === "GET" && urlPath === "/api/logs") {
    const suppliedKey = req.headers["x-admin-key"] || "";

    if (!ADMIN_KEY || suppliedKey !== ADMIN_KEY) {
      return sendJson(res, 403, {
        ok: false,
        message: "Forbidden (set ADMIN_KEY and send X-Admin-Key)"
      });
    }

    return sendJson(res, 200, {
      ok: true,
      logs: recentLogs
    });
  }

  // =====================================
  // DISCORD VERIFICATION API
  // =====================================

  if (req.method === "POST" && urlPath === "/api/verify") {
    let body;

    try {
      body = await readJsonBody(req);

    } catch (err) {
      const code =
        err.message === "PAYLOAD_TOO_LARGE" ? 413 : 400;

      return sendJson(res, code, {
        ok: false,
        verified: false,
        message: "Invalid JSON body"
      });
    }

    const discordId = String(body.discord_id || "").trim();
    const clientIp = getClientIp(req);
    const timestamp = new Date().toISOString();

    // Validate Discord ID

    if (!isValidDiscordId(discordId)) {
      const entry = {
        timestamp,
        discord_id: discordId,
        allowed: false,
        reason: "invalid_format",
        ip: clientIp
      };

      recordLog(entry);

      return sendJson(res, 400, {
        ok: false,
        verified: false,
        message: "Invalid discord_id"
      });
    }

    // Check Allowlist

    if (
      REQUIRE_ALLOWLIST &&
      !loadAllowlist().has(discordId)
    ) {
      const entry = {
        timestamp,
        discord_id: discordId,
        allowed: false,
        reason: "not_in_allowlist",
        ip: clientIp
      };

      recordLog(entry);
      await notifyDiscordWebhook(entry);

      return sendJson(res, 403, {
        ok: false,
        verified: false,
        message: "Discord ID not allowed"
      });
    }

    // Verification successful

    const entry = {
      timestamp,
      discord_id: discordId,
      allowed: true,
      reason: "verified",
      ip: clientIp
    };

    recordLog(entry);
    await notifyDiscordWebhook(entry);

    return sendJson(res, 200, {
      ok: true,
      verified: true,
      message: "Verified"
    });
  }

  // =====================================
  // 404 NOT FOUND
  // =====================================

  return sendJson(res, 404, {
    ok: false,
    message: "Not found"
  });
});

// =====================================
// START SERVER
// =====================================

server.listen(PORT, "0.0.0.0", () => {
  console.log(
    `MenuSense Verify Server listening on port ${PORT} (allowlist=${REQUIRE_ALLOWLIST})`
  );
});
