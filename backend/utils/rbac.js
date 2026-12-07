
const User = require("../models/User");
const Role = require("../models/Role");

function missingPermissions(requiredPermissions = [], actorPermissions = new Set()) {
  const granted = actorPermissions instanceof Set
    ? actorPermissions
    : new Set(actorPermissions || []);

  return [...new Set(requiredPermissions)].filter(
    (permission) => !granted.has(permission)
  );
}

async function isLastSuperAdmin(user) {
  if (!user) return false;

  const superAdminRole = await Role.findOne({
    code: "super-admin",
  }).select("_id");

  if (!superAdminRole) return false;

  const hasSuperAdminRole = (user.roles || []).some((role) => {
    const roleId = role?._id || role;
    return String(roleId) === String(superAdminRole._id);
  });

  if (!hasSuperAdminRole) return false;

  // BR-05: phải luôn còn ít nhất 1 super-admin ACTIVE.
  // Đếm super-admin active KHÁC user này (tài khoản locked không tính,
  // vì locked thì không đăng nhập được để quản trị).
  const others = await User.countDocuments({
    _id: { $ne: user._id },
    roles: superAdminRole._id,
    status: "active",
  });

  return others === 0;
}

module.exports = {
  missingPermissions,
  isLastSuperAdmin,
};
