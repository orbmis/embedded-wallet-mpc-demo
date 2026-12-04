import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";
import type { IncomingMessage } from "http";

const JWKS_URL = process.env["JWKS_URL"] ?? "http://localhost:7052/.well-known/jwks.json";
const AUDIENCE = "mpc-wallet";

const jwks = createRemoteJWKSet(new URL(JWKS_URL));

export interface AuthedUser {
  userId: string;
  email?: string;
}

export async function verifyJwt(token: string): Promise<AuthedUser> {
  const { payload } = await jwtVerify<JWTPayload & { email?: string }>(token, jwks, {
    audience: AUDIENCE,
  });
  const userId = payload.sub;
  if (!userId) throw new Error("JWT missing sub claim");
  return { userId, email: payload.email };
}

export async function authFromWsRequest(req: IncomingMessage): Promise<AuthedUser> {
  const url = new URL(req.url ?? "/", "http://localhost");
  const token = url.searchParams.get("jwt") ?? "";
  if (!token) throw new Error("missing jwt query param");
  return verifyJwt(token);
}

export async function authFromHttpHeader(authHeader: string | undefined): Promise<AuthedUser> {
  if (!authHeader?.startsWith("Bearer ")) throw new Error("missing Authorization header");
  return verifyJwt(authHeader.slice(7));
}
