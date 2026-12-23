// Resolve a MEGA public file id, and proxy encrypted byte ranges.
// The browser service worker decrypts ranges locally and feeds <video>.
module.exports = async (req, res) => {
  const id = String((req.query && req.query.id) || "").trim();
  if (!/^[\w-]{6,20}$/.test(id)) {
    res.status(400).json({ error: "invalid id" });
    return;
  }
  try {
    const r = await fetch("https://g.api.mega.co.nz/cs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify([{ a: "g", g: 1, p: id }]),
    });
    const data = (await r.json())[0];
    if (!data || !data.g) {
      res.status(404).json({ error: "not found" });
      return;
    }
    const start = parseInt(req.query.start, 10);
    const end = parseInt(req.query.end, 10);
    if (Number.isFinite(start) && Number.isFinite(end) && end >= start && end - start < 16 * 1024 * 1024) {
      const dl = await fetch(data.g, { headers: { Range: `bytes=${start}-${end}` } });
      if (!dl.ok && dl.status !== 206) {
        res.status(502).json({ error: "download failed" });
        return;
      }
      const buf = Buffer.from(await dl.arrayBuffer());
      res.setHeader("Content-Type", "application/octet-stream");
      res.setHeader("Cache-Control", "no-store");
      res.status(200).send(buf);
      return;
    }
    res.setHeader("Cache-Control", "no-store");
    res.status(200).json({ url: data.g, size: data.s });
  } catch (e) {
    res.status(502).json({ error: "mega api failed" });
  }
};
