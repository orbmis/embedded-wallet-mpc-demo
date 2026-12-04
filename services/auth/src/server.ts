import express from "express";
import { betterAuth } from "better-auth";
import { jwt } from "better-auth/plugins";
import pg from "pg";

const { Pool } = pg;

const PORT = Number(process.env["PORT"] ?? 3000);
const DB_URL = process.env["DATABASE_URL"] ?? "";
const JWT_SECRET = process.env["JWT_SECRET"] ?? "";
const BASE_URL = process.env["BETTER_AUTH_BASE_URL"] ?? `http://localhost:${PORT}`;
const ALLOWED_ORIGINS = (process.env["ALLOWED_ORIGINS"] ?? "http://localhost:7060").split(",");

if (!JWT_SECRET) throw new Error("JWT_SECRET is required");

const pool = new Pool({ connectionString: DB_URL });

const auth = betterAuth({
  database: { db: pool, type: "pg" },
  baseURL: BASE_URL,
  secret: JWT_SECRET,
  trustedOrigins: ALLOWED_ORIGINS,
  emailAndPassword: { enabled: true },
  plugins: [
    jwt(),
  ],
  socialProviders: process.env["GOOGLE_CLIENT_ID"]
    ? {
        google: {
          clientId: process.env["GOOGLE_CLIENT_ID"]!,
          clientSecret: process.env["GOOGLE_CLIENT_SECRET"]!,
        },
      }
    : undefined,
});

const app = express();

app.use((req, res, next) => {
  const origin = req.headers.origin ?? "";
  if (ALLOWED_ORIGINS.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type,Authorization");
  }
  if (req.method === "OPTIONS") { res.sendStatus(204); return; }
  next();
});

app.get("/health", (_req, res) => res.json({ status: "ok" }));

// Better Auth handles all /api/auth/* routes and /.well-known/jwks.json
app.all("*", async (req, res) => {
  const response = await auth.handler(req as unknown as Request);
  res.status(response.status);
  response.headers.forEach((v, k) => res.setHeader(k, v));
  const body = await response.text();
  res.send(body);
});

app.listen(PORT, () => {
  console.log(`auth_service listening on :${PORT} (baseURL: ${BASE_URL})`);
});
