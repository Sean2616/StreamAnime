// Download the current SukaIndo APK from Google Drive through Vercel so
// opening /apk starts the download without Drive warning page.
const FILE_ID = "10cvGEKEhc20r9Hv3LkrG-bA4gK9Bhc3w";

module.exports = async (req, res) => {
  if (req.method !== "GET" && req.method !== "HEAD") {
    res.setHeader("Allow", "GET, HEAD");
    res.status(405).json({ error: "method not allowed" });
    return;
  }

  const urls = [
    "https://drive.usercontent.google.com/download?id=" + FILE_ID + "&export=download&confirm=t",
    "https://drive.google.com/uc?id=" + FILE_ID + "&export=download&confirm=t",
  ];

  try {
    let lastStatus = 0;
    for (const url of urls) {
      const upstream = await fetch(url, { redirect: "follow" });
      lastStatus = upstream.status;
      if (!upstream.ok) continue;

      const contentType = upstream.headers.get("content-type") || "";
      if (/text\/html/i.test(contentType)) continue;

      const apk = Buffer.from(await upstream.arrayBuffer());
      // APK is a ZIP package; reject Drive HTML/error pages.
      if (apk.length < 4 || apk[0] !== 0x50 || apk[1] !== 0x4b) continue;

      res.setHeader("Content-Type", "application/vnd.android.package-archive");
      res.setHeader("Content-Disposition", "attachment; filename=\"SukaIndo.apk\"");
      res.setHeader("Content-Length", String(apk.length));
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.status(200).send(req.method === "HEAD" ? Buffer.alloc(0) : apk);
      return;
    }

    res.status(502).json({ error: "APK download unavailable", status: lastStatus });
  } catch (error) {
    res.status(502).json({ error: "APK download unavailable" });
  }
};
