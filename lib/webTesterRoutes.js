const express = require("express");
const { PartnerAccessError } = require("./partnerAccess");
const { WebTesterError } = require("./webTesterAccess");

function createWebTesterRouter({ service }) {
  const router = express.Router();
  router.use((req, res, next) => {
    if (!req.zippiAdmin) return res.status(401).json({ ok: false, error: "admin_auth_required" });
    if (req.method === "POST" && (req.get("origin") !== `${req.protocol}://${req.get("host")}`
        || !req.is("application/json"))) {
      return res.status(403).json({ ok: false, error: "admin_origin_required" });
    }
    next();
  });

  const route = work => async (req, res) => {
    try {
      res.json(await work(req));
    } catch (error) {
      if (error instanceof WebTesterError || (error instanceof PartnerAccessError && error.code === "invalid_email")) {
        return res.status(error.status).json({ ok: false, error: error.code });
      }
      res.status(503).json({ ok: false, error: "web_testers_unavailable" });
    }
  };
  router.get("/", route(() => service.list()));
  router.post("/", route(req => service.grant({ email: req.body?.email, name: req.body?.name })));
  router.post("/revoke", route(req => service.revoke(req.body?.email)));
  router.post("/reinstate", route(req => service.reinstate(req.body?.email)));
  return router;
}

module.exports = { createWebTesterRouter };
