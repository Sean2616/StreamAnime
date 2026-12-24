// Proxy Google Drive byte ranges so the site's own player can stream Drive
// files (history/scene/resume work, no Drive preview iframe).
module.exports = async (req, res) => {
  const id = String((req.query && req.query.id) || "").trim();
  if (!/^[\w-]{10,80}$/.test(id)) {
    res.status(400).json({ error: "invalid id" });
    return;
  }
  const url = "https://drive.usercontent.google.com/download?id=" + encodeURIComponent(id) + "&export=download&confirm=t";
  try {
    const start = parseInt(req.query.start, 10);
    const end = parseInt(req.query.end, 10);
    const headers = {};
    if (Number.isFinite(start) && Number.isFinite(end) && end >= start) {
      headers.Range = `bytes=${start}-${end}`;
    } else {
      headers.Range = "bytes=0-0";
    }
    const dl = await fetch(url, { headers, redirect: "follow" });
    if (!dl.ok && dl.status !== 206) {
      res.status(502).json({ error: "drive download failed", status: dl.status });
      return;
    }
    const range = dl.headers.get("content-range") || "";
    const total = range.includes("/") ? parseInt(range.split("/")[1], 10) : 0;
    const ctype = dl.headers.get("content-type") || "";
    if (!total || /text\/html/i.test(ctype)) {
      res.status(502).json({ error: "drive quota or unavailable", size: 0 });
      return;
    }
    if (!(Number.isFinite(start) && Number.isFinite(end))) {
      res.setHeader("Cache-Control", "no-store");
      res.status(200).json({ size: total });
      return;
    }
    const buf = Buffer.from(await dl.arrayBuffer());
    res.setHeader("Content-Type", "application/octet-stream");
    res.setHeader("Cache-Control", "no-store");
    if (total) res.setHeader("X-Total-Size", String(total));
    res.status(200).send(buf);
  } catch (e) {
    res.status(502).json({ error: "drive proxy failed" });
  }
};
