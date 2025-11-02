"use strict";

require("dotenv").config();

const express = require("express");
const nodemailer = require("nodemailer");
const crypto = require("crypto");
const path = require("path");

const app = express();

// ====== Config ======
const {
  SMTP_HOST,
  SMTP_PORT,
  SMTP_SECURE,
  SMTP_USER,
  SMTP_PASS,
  FORM_RECIPIENT,
  FORM_SENDER,
  STATIC_DIR,
  CODE_TTL_MINUTES,
  TOKEN_TTL_MINUTES,
  PORT
} = process.env;

const CODE_TTL_MS = Math.max(parseInt(CODE_TTL_MINUTES, 10) || 10, 1) * 60 * 1000;
const TOKEN_TTL_MS = Math.max(parseInt(TOKEN_TTL_MINUTES, 10) || 30, 5) * 60 * 1000;
const RESEND_INTERVAL_MS = 60 * 1000;
const MAX_VERIFY_ATTEMPTS = 5;

const pendingVerifications = new Map();
const verifiedTokens = new Map();
const resendThrottle = new Map();

let transporterPromise = null;

// ====== Helpers ======
const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/i;

function hashCode(code) {
  return crypto.createHash("sha256").update(String(code)).digest("hex");
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

async function ensureTransporter() {
  if (transporterPromise) return transporterPromise;

  if (!SMTP_HOST || !SMTP_USER || !SMTP_PASS) {
    throw new Error("SMTP credentials are not configured.");
  }

  const transportConfig = {
    host: SMTP_HOST,
    port: Number(SMTP_PORT) || 465,
    secure: SMTP_SECURE === undefined ? true : SMTP_SECURE !== "false",
    auth: {
      user: SMTP_USER,
      pass: SMTP_PASS
    }
  };

  const transport = nodemailer.createTransport(transportConfig);
  await transport.verify();
  transporterPromise = transport;
  return transporterPromise;
}

async function sendMail(options) {
  const transporter = await ensureTransporter();
  return transporter.sendMail({
    encoding: "utf-8",
    from: FORM_SENDER || SMTP_USER,
    ...options
  });
}

function cleanupExpired() {
  const now = Date.now();
  for (const [id, record] of pendingVerifications.entries()) {
    if (record.expiresAt <= now) {
      pendingVerifications.delete(id);
    }
  }
  for (const [token, record] of verifiedTokens.entries()) {
    if (record.expiresAt <= now) {
      verifiedTokens.delete(token);
    }
  }
  for (const [email, timestamp] of resendThrottle.entries()) {
    if (timestamp + RESEND_INTERVAL_MS <= now) {
      resendThrottle.delete(email);
    }
  }
}

setInterval(cleanupExpired, 60_000).unref?.();

// ====== Middleware ======
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false, limit: "1mb" }));

const staticDir = STATIC_DIR
  ? path.resolve(process.cwd(), STATIC_DIR)
  : __dirname;

app.use(
  express.static(staticDir, {
    extensions: ["html"],
    setHeaders(res, filePath) {
      if (path.extname(filePath) === ".html") {
        res.setHeader("Content-Type", "text/html; charset=utf-8");
      }
    }
  })
);

// ====== Routes ======
app.post("/api/request-code", async (req, res) => {
  let email = "";
  let verificationId = "";
  try {
    const rawEmail = typeof req.body.email === "string" ? req.body.email : "";
    email = rawEmail.trim();

    if (!emailPattern.test(email)) {
      return res.status(400).json({ ok: false, error: "invalid_email" });
    }

    const now = Date.now();
    const lastSentAt = resendThrottle.get(email);
    if (lastSentAt && now - lastSentAt < RESEND_INTERVAL_MS) {
      const retryAfter = Math.ceil((RESEND_INTERVAL_MS - (now - lastSentAt)) / 1000);
      return res
        .status(429)
        .json({ ok: false, error: "rate_limited", retryAfter });
    }

    if (!FORM_RECIPIENT) {
      return res.status(500).json({ ok: false, error: "server_unconfigured" });
    }

    verificationId = crypto.randomUUID();
    const code = crypto.randomInt(0, 1_000_000).toString().padStart(6, "0");
    const codeHash = hashCode(code);
    const expiresAt = now + CODE_TTL_MS;

    // Remove older pending verifications for this email
    for (const [id, record] of pendingVerifications.entries()) {
      if (record.email.toLowerCase() === email.toLowerCase()) {
        pendingVerifications.delete(id);
      }
    }

    pendingVerifications.set(verificationId, {
      email,
      codeHash,
      createdAt: now,
      expiresAt,
      attempts: 0
    });

    resendThrottle.set(email, now);

    const codeText =
      `Ваш код подтверждения email для марафона «Активация-7»: ${code}\n\n` +
      `Срок действия кода — ${Math.round(CODE_TTL_MS / 60000)} минут.`;

    const codeHtml = `
      <p>Здравствуйте!</p>
      <p>Ваш код подтверждения email для марафона «Активация-7»:</p>
      <p style="font-size:20px;font-weight:bold;letter-spacing:4px;">${code}</p>
      <p>Срок действия кода — ${Math.round(CODE_TTL_MS / 60000)} минут.</p>
      <p>Если вы не запрашивали код, просто проигнорируйте это письмо.</p>
    `;

    await sendMail({
      to: email,
      subject: "Код подтверждения email — «Активация-7»",
      text: codeText,
      html: codeHtml
    });

    res.json({
      ok: true,
      verificationId,
      expiresIn: Math.floor(CODE_TTL_MS / 1000)
    });
  } catch (error) {
    console.error("Failed to issue verification code:", error);
    if (verificationId) pendingVerifications.delete(verificationId);
    if (email) resendThrottle.delete(email);
    res.status(500).json({ ok: false, error: "server_error" });
  }
});

app.post("/api/verify-code", (req, res) => {
  const verificationId =
    typeof req.body.verificationId === "string" ? req.body.verificationId : "";
  const code = typeof req.body.code === "string" ? req.body.code.trim() : "";

  if (!verificationId || !/^\d{6}$/.test(code)) {
    return res.status(400).json({ ok: false, error: "invalid_payload" });
  }

  const record = pendingVerifications.get(verificationId);
  if (!record) {
    return res.status(410).json({ ok: false, error: "expired" });
  }

  if (record.expiresAt <= Date.now()) {
    pendingVerifications.delete(verificationId);
    return res.status(410).json({ ok: false, error: "expired" });
  }

  const hashed = hashCode(code);
  if (hashed !== record.codeHash) {
    record.attempts += 1;
    if (record.attempts >= MAX_VERIFY_ATTEMPTS) {
      pendingVerifications.delete(verificationId);
      return res.status(423).json({ ok: false, error: "too_many_attempts" });
    }
    return res
      .status(401)
      .json({ ok: false, error: "invalid_code", remainingAttempts: MAX_VERIFY_ATTEMPTS - record.attempts });
  }

  pendingVerifications.delete(verificationId);
  const verificationToken = crypto.randomBytes(32).toString("hex");
  verifiedTokens.set(verificationToken, {
    email: record.email,
    issuedAt: Date.now(),
    expiresAt: Date.now() + TOKEN_TTL_MS
  });

  res.json({
    ok: true,
    verificationToken,
    email: record.email,
    expiresIn: Math.floor(TOKEN_TTL_MS / 1000)
  });
});

app.post("/api/submit", async (req, res) => {
  try {
    const verificationToken =
      typeof req.body.verificationToken === "string" ? req.body.verificationToken : "";

    if (!verificationToken) {
      return res.status(400).json({ ok: false, error: "missing_token" });
    }

    const verified = verifiedTokens.get(verificationToken);
    if (!verified || verified.expiresAt <= Date.now()) {
      verifiedTokens.delete(verificationToken);
      return res.status(401).json({ ok: false, error: "token_invalid" });
    }

    const formValues = req.body || {};
    const email =
      typeof formValues.email === "string" ? formValues.email.trim() : "";

    if (!email || email.toLowerCase() !== verified.email.toLowerCase()) {
      return res.status(400).json({ ok: false, error: "email_mismatch" });
    }

    const fields = [
      ["full_name_location", "Имя и город"],
      ["daily_activity", "Чем занимается участник"],
      ["employment_status", "Статус занятости"],
      ["motivation", "Что привлекло в курсе"],
      ["practice_experience", "Опыт практик"],
      ["current_state", "Текущее состояние"],
      ["ideal_result", "Желаемый результат"],
      ["time_commitment", "Готовность уделять время"],
      ["participation_format", "Предпочтительный формат участия"],
      ["challenges", "Сложности или особенности"],
      ["email", "Email участника"],
      ["language", "Язык анкеты"]
    ];

    const formatLabels = {
      online: "Онлайн",
      offline: "Офлайн",
      hybrid: "Комбинированный"
    };

    const dataLines = [];
    const htmlRows = [];
    for (const [name, label] of fields) {
      let value = formValues[name];
      if (typeof value !== "string") value = "";
      let display = value.trim();
      if (!display) display = "—";
      if (name === "participation_format" && value) {
        display = formatLabels[value] || value;
      }
      dataLines.push(`${label}:\n${display}`);
      htmlRows.push(
        `<tr><th align="left" style="padding:6px 8px;vertical-align:top;background:#f4f7fb;">${escapeHtml(label)}</th><td style="padding:6px 8px;vertical-align:top;">${escapeHtml(display)}</td></tr>`
      );
    }

    const requestInfo = [
      `Отправлено: ${new Date().toLocaleString("ru-RU", { timeZone: "Europe/Moscow" })}`,
      `IP: ${req.headers["x-forwarded-for"] || req.ip || "неизвестно"}`
    ];

    const textBody =
      "Получена новая анкета марафона «Активация-7»\n\n" +
      dataLines.join("\n\n") +
      "\n\n" +
      requestInfo.join("\n");

    const htmlBody = `
      <div style="font-family:'Segoe UI',Arial,sans-serif;font-size:15px;line-height:1.5;color:#222;">
        <p>Получена новая анкета марафона «Активация-7».</p>
        <table style="border-collapse:collapse;width:100%;max-width:680px;border:1px solid #d7dfe8;">
          <tbody>
            ${htmlRows.join("")}
          </tbody>
        </table>
        <p style="margin-top:16px;font-size:13px;color:#5a6270;">${escapeHtml(requestInfo.join(" · "))}</p>
      </div>
    `;

    await sendMail({
      to: FORM_RECIPIENT,
      replyTo: email,
      subject: "Новая анкета марафона «Активация-7»",
      text: textBody,
      html: htmlBody
    });

    const autoResponseText =
      "Благодарим за интерес к «Активации-7»!\n\n" +
      "Мы получили вашу анкету и свяжемся с вами в ближайшее время.\n\n" +
      "С любовью, команда проекта.";

    const autoResponseHtml = `
      <div style="font-family:'Segoe UI',Arial,sans-serif;font-size:15px;line-height:1.5;color:#222;">
        <p>Благодарим за интерес к «Активации-7»!</p>
        <p>Мы получили вашу анкету и свяжемся с вами в ближайшее время.</p>
        <p>С любовью,<br>команда проекта.</p>
      </div>
    `;

    await sendMail({
      to: email,
      subject: "Анкета «Активация-7» получена",
      text: autoResponseText,
      html: autoResponseHtml
    });

    verifiedTokens.delete(verificationToken);

    res.json({ ok: true });
  } catch (error) {
    console.error("Failed to process enrollment submission:", error);
    res.status(500).json({ ok: false, error: "server_error" });
  }
});

app.get("/health", (_req, res) => {
  res.json({ ok: true });
});

app.use((req, res, next) => {
  if (req.method === "GET" && req.accepts("html")) {
    return res.sendFile(path.join(staticDir, "index.html"), (err) => {
      if (err) next();
    });
  }
  next();
});

const listenPort = Number(PORT) || 3000;

app.listen(listenPort, () => {
  console.log(`Activation-7 form server listening on port ${listenPort}`);
});
