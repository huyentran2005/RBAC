const Role = require("../models/Role");
const User = require("../models/User");

let pendingWrite = Promise.resolve();

function serializeRbacWrite(...handlers) {
  return async (req, res) => {
    // Chạy lần lượt các thao tác ghi trong một tiến trình backend.
    const previous = pendingWrite;
    let release;
    pendingWrite = new Promise((resolve) => { release = resolve; });
    await previous;
    try {
      for (const handler of handlers) {
        let proceed = false;
        let error;
        await handler(req, res, (err) => {
          error = err;
          proceed = true;
        });
        if (error) throw error;
        if (!proceed) break;
      }
    } finally {
      release();
    }
  };
}

const missingPermissions = (codes, myPermissions) => [...new Set(codes)].filter((c) => !myPermissions.has(c));

async function isLastSuperAdmin(user) {
  // Chỉ chặn thao tác làm mất super-admin đang hoạt động cuối cùng.
  if (user.status !== "active") return false;
  const sa = await Role.findOne({ code: "super-admin" });
  if (!sa || !user.roles.some((r) => String(r._id || r) === String(sa._id))) return false;
  const others = await User.countDocuments({
    _id: { $ne: user._id }, status: "active", roles: sa._id,
  });
  return others === 0;
}

module.exports = { missingPermissions, isLastSuperAdmin, serializeRbacWrite };
