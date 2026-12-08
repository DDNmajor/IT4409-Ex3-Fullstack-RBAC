
const express = require("express");

const Permission = require("../models/Permission");

const {
  fail,
  detail,
  sendWithETag,
} = require("../utils/http");

const {
  authenticate,
  requirePermission,
} = require("../middleware/auth");

const router = express.Router();

router.use(authenticate);

// GET /permissions
router.get(
  "/",
  requirePermission("permissions:read"),
  async (req, res) => {
    const { resource } = req.query;

    if (resource !== undefined && !String(resource).trim()) {
      return fail(
        res,
        400,
        "INVALID_QUERY_PARAMETER",
        "Tham số truy vấn không hợp lệ.",
        [
          detail(
            "resource",
            "INVALID_VALUE",
            "resource không được để trống."
          ),
        ]
      );
    }

    const filter = {};

    if (resource) {
      filter.resource = resource;
    }

    const permissions = await Permission.find(filter)
      .sort({ resource: 1, code: 1 });

    sendWithETag(req, res, {
      data: permissions.map((permission) => ({
        id: String(permission._id),
        code: permission.code,
        resource: permission.resource,
        action: permission.action,
        description: permission.description,
      })),
      meta: {
        totalItems: permissions.length,
      },
    });
  }
);

module.exports = router;
