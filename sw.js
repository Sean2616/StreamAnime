// SukaIndo MEGA native player: decrypt MEGA file stream in-browser.
// Intercepts /mega-stream/<fileId>?k=<key> range requests from <video>.
self.addEventListener("install", (e) => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

const dlCache = new Map(); // fileId -> {url, size, ts}

function b64d(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function getDownload(fileId) {
  const hit = dlCache.get(fileId);
  if (hit && Date.now() - hit.ts < 5 * 60 * 1000) return hit;
  const res = await fetch("/api/mega?id=" + encodeURIComponent(fileId));
  const data = await res.json();
  if (!data || !data.url) throw new Error("MEGA file not found");
  const entry = { url: data.url.replace(/^http:/, "https:"), size: data.size, ts: Date.now() };
  dlCache.set(fileId, entry);
  return entry;
}

async function decryptRange(keyRaw, start, buf) {
  const keyBytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) keyBytes[i] = keyRaw[i] ^ keyRaw[i + 16];
  const nonce = keyRaw.slice(16, 24);
  const blockIndex = Math.floor(start / 16);
  const counter = new Uint8Array(16);
  counter.set(nonce, 0);
  let n = blockIndex;
  for (let i = 15; i >= 8; i--) { counter[i] = n & 0xff; n = Math.floor(n / 256); }
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-CTR" }, false, ["decrypt"]);
  const plain = await crypto.subtle.decrypt({ name: "AES-CTR", counter, length: 64 }, key, buf);
  return new Uint8Array(plain);
}

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (url.pathname.startsWith("/drive-stream/")) {
    event.respondWith((async () => {
      try {
        const fileId = decodeURIComponent(url.pathname.split("/")[2] || "");
        const meta = await (await fetch("/api/drive?id=" + encodeURIComponent(fileId))).json();
        const size = meta.size;
        if (!size) throw new Error("Drive file not found");
        let start = 0, end = size - 1;
        const range = event.request.headers.get("range");
        if (range) {
          const m = range.match(/bytes=(\d*)-(\d*)/);
          if (m) {
            if (m[1]) start = parseInt(m[1], 10);
            if (m[2]) end = Math.min(size - 1, parseInt(m[2], 10));
          }
        }
        end = Math.min(end, start + 8 * 1024 * 1024 - 1, size - 1);
        const res = await fetch("/api/drive?id=" + encodeURIComponent(fileId) + "&start=" + start + "&end=" + end);
        if (!res.ok) throw new Error("drive fetch " + res.status);
        const body = new Uint8Array(await res.arrayBuffer());
        return new Response(body, {
          status: 206,
          headers: {
            "Content-Type": "video/mp4",
            "Content-Range": `bytes ${start}-${start + body.length - 1}/${size}`,
            "Content-Length": String(body.length),
            "Accept-Ranges": "bytes",
          },
        });
      } catch (err) {
        return new Response("Drive stream error: " + err.message, { status: 502 });
      }
    })());
    return;
  }
  if (!url.pathname.startsWith("/mega-stream/")) return;
  event.respondWith((async () => {
    try {
      const fileId = decodeURIComponent(url.pathname.split("/")[2] || "");
      const keyRaw = b64d(url.searchParams.get("k") || "");
      const { url: dl, size } = await getDownload(fileId);
      let start = 0, end = size - 1;
      const range = event.request.headers.get("range");
      if (range) {
        const m = range.match(/bytes=(\d*)-(\d*)/);
        if (m) {
          if (m[1]) start = parseInt(m[1], 10);
          if (m[2]) end = Math.min(size - 1, parseInt(m[2], 10));
        }
      }
      // cap chunk to 8MB per response for smooth streaming
      end = Math.min(end, start + 8 * 1024 * 1024 - 1, size - 1);
      const alignedStart = Math.floor(start / 16) * 16;
      let res;
      try { res = await fetch("/api/mega?id=" + encodeURIComponent(fileId) + "&start=" + alignedStart + "&end=" + end); }
      catch (e2) { dlCache.delete(fileId); throw new Error("download fetch: " + e2.message); }
      if (!res.ok && res.status !== 206) throw new Error("MEGA download failed " + res.status);
      const enc = new Uint8Array(await res.arrayBuffer());
      const plain = await decryptRange(keyRaw, alignedStart, enc);
      const body = plain.slice(start - alignedStart);
      return new Response(body, {
        status: 206,
        headers: {
          "Content-Type": "video/mp4",
          "Content-Range": `bytes ${start}-${start + body.length - 1}/${size}`,
          "Content-Length": String(body.length),
          "Accept-Ranges": "bytes",
        },
      });
    } catch (err) {
      return new Response("MEGA stream error: " + err.message, { status: 502 });
    }
  })());
});
