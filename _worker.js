/**
 * Nicaisse Auberson Portfolio - Cloudflare Pages / Workers Native Backend
 * 100% Cloudflare Native (Aucun tiers : Pas de Google, Pas de Firebase)
 * Stockage persistant multi-appareils via Cloudflare KV (env.PORTFOLIO_KV)
 */

const DEFAULT_ADMIN_CODE = "2026";
const DEFAULT_ADMIN_NAME = "Nicaisse Auberson";
const MAX_UPLOAD_BYTES = 20 * 1024 * 1024; // 20 Mo max par fichier (limite KV = 25 MiB)

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-File-Name, X-File-Type",
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...corsHeaders,
    },
  });
}

async function getSigningKey(secret) {
  const enc = new TextEncoder();
  return crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

function toBase64Url(bytes) {
  let str = "";
  const arr = new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i++) str += String.fromCharCode(arr[i]);
  return btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(b64) {
  const norm = b64.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(norm);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function signToken(payloadObj, secret) {
  const enc = new TextEncoder();
  const payload = toBase64Url(enc.encode(JSON.stringify(payloadObj)));
  const key = await getSigningKey(secret);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(payload));
  return `${payload}.${toBase64Url(sig)}`;
}

async function verifyToken(req, secret) {
  const authHeader = req.headers.get("Authorization") || "";
  if (!authHeader.startsWith("Bearer ")) return null;
  const token = authHeader.slice(7).trim();
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  try {
    const enc = new TextEncoder();
    const key = await getSigningKey(secret);
    const sigBytes = fromBase64Url(parts[1]);
    const valid = await crypto.subtle.verify("HMAC", key, sigBytes, enc.encode(parts[0]));
    if (!valid) return null;
    const payload = JSON.parse(new TextDecoder().decode(fromBase64Url(parts[0])));
    if (!payload.exp || Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

function sanitizeFilename(name) {
  return String(name || "fichier")
    .replace(/[\r\n"\\\/:*?<>|]+/g, "_")
    .slice(0, 120) || "fichier";
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    const expectedCode = (env && env.ADMIN_CODE) ? String(env.ADMIN_CODE) : DEFAULT_ADMIN_CODE;
    const tokenSecret = (env && env.ADMIN_SECRET) ? String(env.ADMIN_SECRET) : `${expectedCode}_auberson_cf_hmac_v2`;
    const kvBound = Boolean(env && env.PORTFOLIO_KV);

    // =========================================================================
    // 1. API NATIVE CLOUDFLARE
    // =========================================================================
    if (url.pathname.startsWith("/api/")) {
      // État du backend : GET /api/health
      if (url.pathname === "/api/health" && request.method === "GET") {
        return jsonResponse({ ok: true, kvBound });
      }

      // Authentification : POST /api/auth/login
      if (url.pathname === "/api/auth/login" && request.method === "POST") {
        try {
          const body = await request.json();
          const inputCode = String(body.code || "").trim();
          const inputName = String(body.name || "").trim() || DEFAULT_ADMIN_NAME;

          const isMatch =
            inputCode === expectedCode ||
            (!env?.ADMIN_CODE && inputCode.toLowerCase() === "auberson2026");

          if (!isMatch) {
            return jsonResponse({ success: false, error: "Code d'accès incorrect." }, 401);
          }

          const token = await signToken(
            { name: inputName, iat: Date.now(), exp: Date.now() + 14 * 24 * 3600 * 1000 },
            tokenSecret
          );
          return jsonResponse({ success: true, token, name: inputName, kvBound });
        } catch {
          return jsonResponse({ success: false, error: "Requête invalide." }, 400);
        }
      }

      // Lecture globale (Items + Statut) : GET /api/items
      if (url.pathname === "/api/items" && request.method === "GET") {
        try {
          let items = [];
          let status = null;
          if (kvBound) {
            const [kvItems, kvStatus] = await Promise.all([
              env.PORTFOLIO_KV.get("portfolio_items", "json"),
              env.PORTFOLIO_KV.get("portfolio_status", "json"),
            ]);
            if (Array.isArray(kvItems)) items = kvItems;
            if (kvStatus && typeof kvStatus === "object") status = kvStatus;
          }
          return jsonResponse({ success: true, items, status, kvBound });
        } catch (e) {
          return jsonResponse({ success: false, items: [], kvBound, error: e.message }, 500);
        }
      }

      // Ajout d'un élément (Film, Actualité, Fichier, Projet) : POST /api/items
      if (url.pathname === "/api/items" && request.method === "POST") {
        const user = await verifyToken(request, tokenSecret);
        if (!user) {
          return jsonResponse({ success: false, error: "Session expirée ou non autorisée." }, 403);
        }
        if (!kvBound) {
          return jsonResponse(
            {
              success: false,
              kvBound: false,
              error: "Espace KV PORTFOLIO_KV non lié sur Cloudflare.",
            },
            503
          );
        }
        try {
          const newItem = await request.json();
          newItem.id = newItem.id || `cf_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
          newItem.createdAt = newItem.createdAt || new Date().toISOString();
          newItem.author = user.name;

          const current = (await env.PORTFOLIO_KV.get("portfolio_items", "json")) || [];
          const items = [newItem, ...current];
          await env.PORTFOLIO_KV.put("portfolio_items", JSON.stringify(items));

          return jsonResponse({ success: true, item: newItem, items, kvBound: true });
        } catch (e) {
          return jsonResponse({ success: false, error: e.message }, 500);
        }
      }

      // Suppression d'un élément (et de ses fichiers associés dans KV) : DELETE /api/items/:id
      if (url.pathname.startsWith("/api/items/") && request.method === "DELETE") {
        const user = await verifyToken(request, tokenSecret);
        if (!user) {
          return jsonResponse({ success: false, error: "Accès refusé." }, 403);
        }
        if (!kvBound) {
          return jsonResponse({ success: false, kvBound: false, error: "KV non lié." }, 503);
        }
        try {
          const idToDelete = decodeURIComponent(url.pathname.replace("/api/items/", ""));
          const current = (await env.PORTFOLIO_KV.get("portfolio_items", "json")) || [];
          const target = current.find((it) => it.id === idToDelete);
          const remaining = current.filter((it) => it.id !== idToDelete);

          await env.PORTFOLIO_KV.put("portfolio_items", JSON.stringify(remaining));

          // Nettoyage des fichiers binaires liés s'il y en a
          if (target) {
            const cleanups = [];
            if (target.fileId) cleanups.push(env.PORTFOLIO_KV.delete(`file:${target.fileId}`));
            if (target.posterFileId) cleanups.push(env.PORTFOLIO_KV.delete(`file:${target.posterFileId}`));
            if (cleanups.length) await Promise.all(cleanups);
          }

          return jsonResponse({ success: true, deletedId: idToDelete, remaining });
        } catch (e) {
          return jsonResponse({ success: false, error: e.message }, 500);
        }
      }

      // Upload de n'importe quel fichier ou affiche : POST /api/upload
      if (url.pathname === "/api/upload" && request.method === "POST") {
        const user = await verifyToken(request, tokenSecret);
        if (!user) {
          return jsonResponse({ success: false, error: "Session expirée ou non autorisée." }, 403);
        }
        if (!kvBound) {
          return jsonResponse(
            {
              success: false,
              kvBound: false,
              error: "Espace KV PORTFOLIO_KV non lié sur Cloudflare.",
            },
            503
          );
        }
        try {
          const contentType = request.headers.get("Content-Type") || "";
          let buffer, fileName, fileType;

          if (contentType.includes("multipart/form-data")) {
            const formData = await request.formData();
            const file = formData.get("file");
            if (!file || typeof file === "string") {
              return jsonResponse({ success: false, error: "Aucun fichier reçu." }, 400);
            }
            if (file.size > MAX_UPLOAD_BYTES) {
              return jsonResponse({ success: false, error: "Fichier trop volumineux (max 20 Mo)." }, 413);
            }
            buffer = await file.arrayBuffer();
            fileName = sanitizeFilename(file.name);
            fileType = file.type || "application/octet-stream";
          } else {
            buffer = await request.arrayBuffer();
            if (buffer.byteLength === 0) {
              return jsonResponse({ success: false, error: "Fichier vide." }, 400);
            }
            if (buffer.byteLength > MAX_UPLOAD_BYTES) {
              return jsonResponse({ success: false, error: "Fichier trop volumineux (max 20 Mo)." }, 413);
            }
            fileName = sanitizeFilename(request.headers.get("X-File-Name") || "document");
            fileType = request.headers.get("X-File-Type") || contentType || "application/octet-stream";
          }

          const fileId = `f_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
          await env.PORTFOLIO_KV.put(`file:${fileId}`, buffer, {
            metadata: { name: fileName, type: fileType, size: buffer.byteLength },
          });

          return jsonResponse({
            success: true,
            fileId,
            name: fileName,
            type: fileType,
            size: buffer.byteLength,
            url: `/api/files/${fileId}`,
          });
        } catch (e) {
          return jsonResponse({ success: false, error: e.message }, 500);
        }
      }

      // Téléchargement / affichage direct d'un fichier stocké sur Cloudflare : GET /api/files/:fileId
      if (url.pathname.startsWith("/api/files/") && request.method === "GET") {
        if (!kvBound) {
          return new Response("Stockage Cloudflare KV non configuré", { status: 503 });
        }
        try {
          const fileId = decodeURIComponent(url.pathname.replace("/api/files/", ""));
          const { value, metadata } = await env.PORTFOLIO_KV.getWithMetadata(`file:${fileId}`, "arrayBuffer");
          if (!value) {
            return new Response("Fichier introuvable", { status: 404 });
          }
          const isInline = url.searchParams.get("inline") === "1";
          const safeName = sanitizeFilename(metadata?.name || "fichier");
          return new Response(value, {
            headers: {
              "Content-Type": metadata?.type || "application/octet-stream",
              "Content-Disposition": `${isInline ? "inline" : "attachment"}; filename="${safeName}"`,
              "Cache-Control": "public, max-age=31536000",
              ...corsHeaders,
            },
          });
        } catch (e) {
          return new Response("Erreur lecture fichier: " + e.message, { status: 500 });
        }
      }

      // Statut en direct : GET / POST /api/status
      if (url.pathname === "/api/status") {
        if (request.method === "POST") {
          const user = await verifyToken(request, tokenSecret);
          if (!user) {
            return jsonResponse({ success: false, error: "Accès refusé." }, 403);
          }
          if (!kvBound) {
            return jsonResponse({ success: false, kvBound: false, error: "KV non lié." }, 503);
          }
          const body = await request.json();
          await env.PORTFOLIO_KV.put("portfolio_status", JSON.stringify(body));
          return jsonResponse({ success: true, status: body });
        }
        let status = null;
        if (kvBound) {
          status = await env.PORTFOLIO_KV.get("portfolio_status", "json");
        }
        return jsonResponse({ success: true, status, kvBound });
      }

      return jsonResponse({ error: "Route API non trouvée." }, 404);
    }

    // =========================================================================
    // 2. DISTRIBUTION DES FICHIERS STATIQUES DU SITE
    // =========================================================================
    if (env && env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return new Response("Not Found", { status: 404 });
  },
};
