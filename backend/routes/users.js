const express = require("express");
const bcrypt = require("bcryptjs");

const User = require("../models/User");
const Role = require("../models/Role");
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
  userView,
  roleSummary,
  PASSWORD_RE,
} = require("../utils/http");

const { authenticate, requirePermission } = require("../middleware/auth");
const {
  missingPermissions,
  isLastSuperAdmin,
} = require("../utils/rbac");

const router = express.Router();

router.use(authenticate);

async function loadUser(req, res, next) {
  const { userId } = req.params;

  if (!isObjectId(userId)) {
    return fail(res, 404, "USER_NOT_FOUND", "Không tìm thấy người dùng.");
  }

  const user = await User.findOne({
    _id: userId,
    status: { $ne: "deleted" },
  }).populate("roles");

  if (!user) {
    return fail(res, 404, "USER_NOT_FOUND", "Không tìm thấy người dùng.");
  }

  req.targetUser = user;
  next();
}

// Nạp role theo :roleId
async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId) ? await Role.findById(roleId) : null;

  if (!role) {
    return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  }

  req.targetRole = role;
  next();
}

const isSelf = (req) => String(req.targetUser._id) === String(req.user._id);

// GET /users
router.get(
  "/",
  requirePermission("users:read"),
  async (req, res) => {
    const details = [];
    const { page, limit } = parsePaging(req.query, details);

    // Chỉ các trường đề cho phép sắp xếp (trang 11)
    const sort = parseSort(
      req.query.sort || "-createdAt",
      ["fullName", "email", "createdAt", "lastLoginAt"],
      details
    );

    const { q, status, roleId } = req.query;

    if (q !== undefined && String(q).trim().length < 2) {
      details.push(
        detail("q", "INVALID_VALUE", "Từ khóa tìm kiếm phải có ít nhất 2 ký tự.")
      );
    }

    if (status !== undefined && !["active", "locked"].includes(status)) {
      details.push(
        detail("status", "INVALID_VALUE", "status chỉ nhận active hoặc locked.")
      );
    }

    if (roleId !== undefined && !isObjectId(roleId)) {
      details.push(
        detail("roleId", "INVALID_VALUE", "roleId không phải ObjectId hợp lệ.")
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

    const filter = { status: { $ne: "deleted" } };

    if (status) filter.status = status;
    if (roleId) filter.roles = roleId;

    if (q) {
      const keyword = new RegExp(escapeRegex(String(q).trim()), "i");
      filter.$or = [
        { fullName: keyword },
        { email: keyword },
      ];
    }

    const [users, totalItems] = await Promise.all([
      User.find(filter)
        .populate("roles")
        // thêm _id để thứ tự ổn định khi nhiều bản ghi trùng giá trị sắp xếp
        .sort({ ...sort, _id: 1 })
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

// POST /users
router.post(
  "/",
  requirePermission("users:create"),
  async (req, res) => {
    const body = req.body || {}; // Express 5: không có body -> req.body là undefined
    const allowed = ["email", "fullName", "phone", "password", "roleIds"];
    const details = notAllowedFields(body, allowed);

    const { email, fullName, phone, password, roleIds } = body;

    if (roleIds !== undefined) {
      if (
        !Array.isArray(roleIds)
        || roleIds.some((id) => !isObjectId(id))
      ) {
        details.push(
          detail("roleIds", "INVALID_VALUE", "roleIds phải là mảng ObjectId hợp lệ.")
        );
      }
    }

    if (!password) {
      details.push(detail("password", "REQUIRED", "Mật khẩu không được để trống."));
    } else if (typeof password !== "string" || !PASSWORD_RE.test(password)) {
      details.push(
        detail(
          "password",
          "WEAK_PASSWORD",
          "Mật khẩu cần ít nhất 8 ký tự, có chữ hoa, số và ký tự đặc biệt."
        )
      );
    }

    if (details.length) {
      return fail(
        res,
        400,
        "VALIDATION_ERROR",
        "Dữ liệu đầu vào không hợp lệ.",
        details
      );
    }

    const uniqueRoleIds = [...new Set(roleIds || [])];
    let roles;

    if (uniqueRoleIds.length) {
      // Gán vai trò khi tạo cần thêm quyền roles:assign
      if (!req.permissions.has("roles:assign")) {
        return fail(
          res,
          403,
          "FORBIDDEN",
          "Gán vai trò khi tạo người dùng cần quyền roles:assign."
        );
      }

      roles = await Role.find({ _id: { $in: uniqueRoleIds } });

      if (roles.length !== uniqueRoleIds.length) {
        return fail(res, 400, "ROLE_NOT_FOUND", "Có vai trò không tồn tại trong roleIds.");
      }

      const requiredPermissions = roles.flatMap((role) => role.permissions || []);
      const missing = missingPermissions(requiredPermissions, req.permissions);

      if (missing.length) {
        return fail(
          res,
          403,
          "PRIVILEGE_ESCALATION",
          `Bạn không thể gán vai trò có quyền mà bạn không có: ${missing.join(", ")}.`
        );
      }
    } else {
      // Không chỉ định vai trò -> mặc định member (trang 7)
      roles = await Role.find({ code: "member" });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    // Email trùng (kể cả tài khoản đã xóa mềm) -> unique index -> error handler trả 409 EMAIL_ALREADY_EXISTS
    const user = await User.create({
      email,
      fullName,
      phone: phone || null,
      passwordHash,
      roles: roles.map((r) => r._id),
    });

    await user.populate("roles");

    res.location(`${req.baseUrl}/${user._id}`);
    // Trả trực tiếp tài nguyên, không bọc trong { data } (trang 8)
    return res.status(201).json(userView(user));
  }
);

// GET /users/:userId
router.get(
  "/:userId",
  requirePermission("users:read"),
  loadUser,
  (req, res) => {
    res.json(userView(req.targetUser));
  }
);

// PATCH /users/:userId
router.patch(
  "/:userId",
  requirePermission("users:update"),
  loadUser,
  async (req, res) => {
    const user = req.targetUser;
    const body = req.body || {};
    const allowed = ["email", "fullName", "phone", "status"];
    const details = notAllowedFields(body, allowed);

    const { status } = body;

    if (status !== undefined && !["active", "locked"].includes(status)) {
      details.push(
        detail("status", "INVALID_VALUE", "status chỉ nhận active hoặc locked.")
      );
    }

    if (details.length) {
      return fail(
        res,
        400,
        "VALIDATION_ERROR",
        "Dữ liệu đầu vào không hợp lệ.",
        details
      );
    }

    if (isSelf(req) && status === "locked") {
      return fail(
        res,
        403,
        "SELF_ACTION_FORBIDDEN",
        "Bạn không thể tự khóa tài khoản của mình."
      );
    }

    if (
      status === "locked"
      && await isLastSuperAdmin(user)
    ) {
      return fail(
        res,
        409,
        "LAST_SUPER_ADMIN",
        "Không thể khóa super-admin cuối cùng."
      );
    }

    if (body.email !== undefined) {
      // BR-01: email duy nhất kể cả tài khoản đã xóa mềm -> không loại trừ "deleted"
      const duplicate = await User.exists({
        email: String(body.email).toLowerCase().trim(),
        _id: { $ne: user._id },
      });

      if (duplicate) {
        return fail(
          res,
          409,
          "EMAIL_ALREADY_EXISTS",
          "Email đã được sử dụng."
        );
      }

      user.email = body.email;
    }

    if (body.fullName !== undefined) {
      user.fullName = body.fullName;
    }

    if (body.phone !== undefined) {
      user.phone = body.phone || null;
    }

    if (status !== undefined) {
      user.status = status;
    }

    await user.save(); // save() chạy lại validator của schema

    res.json(userView(user)); // roles vẫn đang được populate từ loadUser
  }
);

// DELETE /users/:userId — xóa mềm
router.delete(
  "/:userId",
  requirePermission("users:delete"),
  loadUser,
  async (req, res) => {
    const user = req.targetUser;

    if (isSelf(req)) {
      return fail(
        res,
        403,
        "SELF_ACTION_FORBIDDEN",
        "Bạn không thể tự xóa tài khoản của mình."
      );
    }

    if (await isLastSuperAdmin(user)) {
      return fail(
        res,
        409,
        "LAST_SUPER_ADMIN",
        "Không thể xóa super-admin cuối cùng."
      );
    }

    user.status = "deleted";
    await user.save();

    return res.status(204).end();
  }
);

// GET /users/:userId/roles
router.get(
  "/:userId/roles",
  requirePermission("users:read"),
  loadUser,
  (req, res) => {
    const roles = (req.targetUser.roles || [])
      .filter((role) => role && role.code)
      .map(roleSummary);

    res.json({
      data: roles,
      meta: { totalItems: roles.length },
    });
  }
);

// GET /users/:userId/permissions — quyền hiệu lực + nguồn gốc (mở rộng)
router.get(
  "/:userId/permissions",
  requirePermission("users:read"),
  loadUser,
  async (req, res) => {
    const roles = (req.targetUser.roles || []).filter((role) => role && role.code);

    const sources = new Map();
    for (const role of roles) {
      for (const code of role.permissions) {
        if (!sources.has(code)) sources.set(code, []);
        sources.get(code).push(roleSummary(role));
      }
    }

    const permissions = await Permission.find({ code: { $in: [...sources.keys()] } })
      .sort({ resource: 1, code: 1 });

    const data = permissions.map((p) => ({
      code: p.code,
      resource: p.resource,
      action: p.action,
      description: p.description,
      grantedBy: sources.get(p.code),
    }));

    res.json({ data, meta: { totalItems: data.length } });
  }
);

// PUT /users/:userId/roles/:roleId — gán vai trò (idempotent)
router.put(
  "/:userId/roles/:roleId",
  requirePermission("roles:assign"),
  loadUser,
  loadRole,
  async (req, res) => {
    const role = req.targetRole;
    const missing = missingPermissions(role.permissions, req.permissions);

    if (missing.length) {
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Không thể gán vai trò '${role.code}' vì bạn không có quyền: ${missing.join(", ")}.`
      );
    }

    // $addToSet: chỉ thêm khi chưa có -> gọi nhiều lần vẫn không trùng
    await User.updateOne(
      { _id: req.targetUser._id },
      { $addToSet: { roles: role._id } }
    );

    return res.status(204).end();
  }
);

// DELETE /users/:userId/roles/:roleId — gỡ vai trò (idempotent)
router.delete(
  "/:userId/roles/:roleId",
  requirePermission("roles:assign"),
  loadUser,
  loadRole,
  async (req, res) => {
    const user = req.targetUser;
    const role = req.targetRole;

    if (isSelf(req)) {
      return fail(
        res,
        403,
        "SELF_ACTION_FORBIDDEN",
        "Bạn không thể tự gỡ vai trò của mình."
      );
    }

    const missing = missingPermissions(role.permissions, req.permissions);

    if (missing.length) {
      return fail(
        res,
        403,
        "PRIVILEGE_ESCALATION",
        `Không thể gỡ vai trò '${role.code}' vì bạn không có quyền: ${missing.join(", ")}.`
      );
    }

    const hasRole = (user.roles || []).some(
      (r) => String(r?._id || r) === String(role._id)
    );

    if (!hasRole) {
      return res.status(204).end(); // vốn không có -> vẫn 204
    }

    if (
      role.code === "super-admin"
      && await isLastSuperAdmin(user)
    ) {
      return fail(
        res,
        409,
        "LAST_SUPER_ADMIN",
        "Không thể gỡ vai trò super-admin khỏi super-admin cuối cùng."
      );
    }

    await User.updateOne(
      { _id: user._id },
      { $pull: { roles: role._id } }
    );

    return res.status(204).end();
  }
);

module.exports = router;
