const express = require("express");

const Role = require("../models/Role");
const User = require("../models/User");
const Permission = require("../models/Permission");

const {
  fail,
  detail,
  notAllowedFields,
  isObjectId,
  parsePaging,
  parseSort,
  escapeRegex,
  pageMeta,
  roleView,
  userView,
} = require("../utils/http");

const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions } = require("../utils/rbac");

const router = express.Router();

router.use(authenticate);

// Nạp role theo :roleId — middleware đặt SAU requirePermission
// (xác thực → phân quyền → nạp tài nguyên → xử lý)
async function loadRole(req, res, next) {
  const { roleId } = req.params;

  if (!isObjectId(roleId)) {
    return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  }

  const role = await Role.findById(roleId);

  if (!role) {
    return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  }

  req.targetRole = role;
  next();
}

// Số người dùng (chưa bị xóa) đang mang role
async function countUsers(roleId) {
  return User.countDocuments({
    roles: roleId,
    status: { $ne: "deleted" },
  });
}

// Kiểm tra mảng mã quyền: đúng kiểu và tồn tại trong danh mục.
// Trả null nếu hợp lệ, hoặc { status, code, message, details } để fail().
async function checkPermissionList(codes) {
  if (!Array.isArray(codes) || codes.some((p) => typeof p !== "string")) {
    return {
      status: 400,
      code: "VALIDATION_ERROR",
      message: "Dữ liệu đầu vào không hợp lệ.",
      details: [detail("permissions", "INVALID_TYPE", "permissions phải là mảng mã quyền.")],
    };
  }

  const found = new Set(
    (await Permission.find({ code: { $in: codes } }).select("code")).map((p) => p.code)
  );
  const unknown = [...new Set(codes)].filter((code) => !found.has(code));

  if (unknown.length) {
    return {
      status: 400,
      code: "PERMISSION_NOT_FOUND",
      message: "Danh sách quyền chứa mã không tồn tại.",
      details: unknown.map((p) => detail("permissions", "NOT_FOUND", `Quyền '${p}' không tồn tại.`)),
    };
  }

  return null;
}

function permissionView(permission) {
  return {
    code: permission.code,
    resource: permission.resource,
    action: permission.action,
    description: permission.description,
  };
}

// GET /roles
router.get(
  "/",
  requirePermission("roles:read"),
  async (req, res) => {
    const details = [];
    const { page, limit } = parsePaging(req.query, details);

    const sort = parseSort(
      req.query.sort || "name",
      ["name", "code", "createdAt"],
      details
    );

    const { q } = req.query;

    if (q !== undefined && String(q).trim().length < 2) {
      details.push(
        detail("q", "INVALID_VALUE", "Từ khóa tìm kiếm phải có ít nhất 2 ký tự.")
      );
    }

    if (details.length) {
      return fail(
        res,
        400,
        "INVALID_QUERY_PARAMETER",
        "Tham số truy vấn không hợp lệ.",
        details
      );
    }

    const filter = {};

    if (q) {
      const keyword = new RegExp(escapeRegex(String(q).trim()), "i");
      filter.$or = [
        { name: keyword },
        { code: keyword },
      ];
    }

    const [roles, totalItems] = await Promise.all([
      Role.find(filter)
        .sort({ ...sort, _id: 1 })
        .skip((page - 1) * limit)
        .limit(limit),
      Role.countDocuments(filter),
    ]);

    const counts = await Promise.all(roles.map((role) => countUsers(role._id)));

    res.json({
      data: roles.map((role, i) => roleView(role, counts[i])),
      meta: pageMeta(page, limit, totalItems),
    });
  }
);

// POST /roles
router.post(
  "/",
  requirePermission("roles:create"),
  async (req, res) => {
    const body = req.body || {};
    const allowed = ["code", "name", "description", "permissions"];
    const details = notAllowedFields(body, allowed);

    if (details.length) {
      return fail(
        res,
        400,
        "VALIDATION_ERROR",
        "Dữ liệu đầu vào không hợp lệ.",
        details
      );
    }

    const permissions = body.permissions === undefined ? [] : body.permissions;
    const invalid = await checkPermissionList(permissions);

    if (invalid) {
      return fail(res, invalid.status, invalid.code, invalid.message, invalid.details);
    }

    // Chống leo thang: chỉ được cấp những quyền mình có (BR-02)
    const missing = missingPermissions(permissions, req.permissions);

    if (missing.length) {
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Bạn không thể cấp quyền mà bạn không có: ${missing.join(", ")}.`
      );
    }

    // code trùng -> unique index -> error handler trả 409 ROLE_CODE_EXISTS
    const role = await Role.create({
      code: body.code,
      name: body.name,
      description: body.description ?? null,
      permissions: [...new Set(permissions)],
    });

    res.location(`${req.baseUrl}/${role._id}`);
    // Trả trực tiếp tài nguyên, không bọc trong { data }
    return res.status(201).json(roleView(role, 0));
  }
);

// GET /roles/:roleId
router.get(
  "/:roleId",
  requirePermission("roles:read"),
  loadRole,
  async (req, res) => {
    const userCount = await countUsers(req.targetRole._id);
    res.json(roleView(req.targetRole, userCount));
  }
);

// PATCH /roles/:roleId — chỉ name, description
router.patch(
  "/:roleId",
  requirePermission("roles:update"),
  loadRole,
  async (req, res) => {
    const role = req.targetRole;
    const body = req.body || {};
    const details = notAllowedFields(body, ["name", "description"]);

    if (details.length) {
      return fail(
        res,
        400,
        "VALIDATION_ERROR",
        "Dữ liệu đầu vào không hợp lệ.",
        details
      );
    }

    if (body.name !== undefined) {
      role.name = body.name;
    }

    if (body.description !== undefined) {
      role.description = body.description;
    }

    await role.save();

    const userCount = await countUsers(role._id);
    res.json(roleView(role, userCount));
  }
);

// DELETE /roles/:roleId
router.delete(
  "/:roleId",
  requirePermission("roles:delete"),
  loadRole,
  async (req, res) => {
    const role = req.targetRole;

    if (role.isSystem) {
      return fail(
        res,
        409,
        "SYSTEM_ROLE_PROTECTED",
        "Không thể xóa vai trò hệ thống."
      );
    }

    const userCount = await countUsers(role._id);

    if (userCount > 0) {
      return fail(
        res,
        409,
        "ROLE_IN_USE",
        "Không thể xóa vai trò đang được gán cho người dùng."
      );
    }

    await role.deleteOne();

    return res.status(204).end();
  }
);

// GET /roles/:roleId/permissions
router.get(
  "/:roleId/permissions",
  requirePermission("roles:read"),
  loadRole,
  async (req, res) => {
    const permissions = await Permission.find({
      code: { $in: req.targetRole.permissions },
    }).sort({ resource: 1, code: 1 });

    res.json({
      data: permissions.map(permissionView),
      meta: { totalItems: permissions.length },
    });
  }
);

// GET /roles/:roleId/users — người dùng đang mang vai trò (mở rộng)
router.get(
  "/:roleId/users",
  requirePermission("roles:read", "users:read"),
  loadRole,
  async (req, res) => {
    const details = [];
    const { page, limit } = parsePaging(req.query, details);

    if (details.length) {
      return fail(
        res,
        400,
        "INVALID_QUERY_PARAMETER",
        "Tham số truy vấn không hợp lệ.",
        details
      );
    }

    const filter = { roles: req.targetRole._id, status: { $ne: "deleted" } };

    const [users, totalItems] = await Promise.all([
      User.find(filter)
        .populate("roles")
        .sort({ fullName: 1, _id: 1 })
        .skip((page - 1) * limit)
        .limit(limit),
      User.countDocuments(filter),
    ]);

    res.json({
      data: users.map(userView),
      meta: pageMeta(page, limit, totalItems),
    });
  }
);

// PUT /roles/:roleId/permissions — thay toàn bộ bộ quyền
router.put(
  "/:roleId/permissions",
  requirePermission("roles:update"),
  loadRole,
  async (req, res) => {
    const role = req.targetRole;
    const body = req.body || {};
    const details = notAllowedFields(body, ["permissions"]);

    if (details.length) {
      return fail(
        res,
        400,
        "VALIDATION_ERROR",
        "Dữ liệu đầu vào không hợp lệ.",
        details
      );
    }

    // Thứ tự theo đề: kiểm tra danh sách (400) -> vai trò hệ thống (409) -> leo thang (403)
    const invalid = await checkPermissionList(body.permissions);

    if (invalid) {
      return fail(res, invalid.status, invalid.code, invalid.message, invalid.details);
    }

    if (role.isSystem) {
      return fail(
        res,
        409,
        "SYSTEM_ROLE_PROTECTED",
        "Không thể thay đổi quyền của vai trò hệ thống."
      );
    }

    const oldPermissions = new Set(role.permissions || []);
    const newPermissions = new Set(body.permissions);

    // Chống leo thang trên PHẦN THAY ĐỔI: quyền thêm vào và quyền bị bớt đi
    const changedPermissions = [
      ...[...newPermissions].filter((p) => !oldPermissions.has(p)),
      ...[...oldPermissions].filter((p) => !newPermissions.has(p)),
    ];

    const missing = missingPermissions(changedPermissions, req.permissions);

    if (missing.length) {
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Bạn không thể thêm/bớt quyền mà bạn không có: ${missing.join(", ")}.`
      );
    }

    role.permissions = [...newPermissions];
    await role.save();

    const userCount = await countUsers(role._id);
    res.json(roleView(role, userCount));
  }
);

module.exports = router;
