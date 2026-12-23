// Resolve a MEGA public file id to its temporary download URL + size.
// The browser service worker then streams/decrypts ranges directly from MEGA.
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
    res.setHeader("Cache-Control", "no-store");
    res.status(200).json({ url: data.g, size: data.s });
  } catch (e) {
    res.status(502).json({ error: "mega api failed" });
  }
};
