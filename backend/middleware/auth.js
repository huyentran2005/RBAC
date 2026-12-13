const jwt = require("jsonwebtoken");
const User = require("../models/User");
const { fail, isObjectId } = require("../utils/http");

async function authenticate(req, res, next) {
  // Kiểm tra token rồi tải lại tài khoản từ database.
  const match = (req.get("Authorization") || "").match(/^Bearer\s+(.+)$/i);
  if (!match) return fail(res, 401, "UNAUTHENTICATED", "Thiếu access token. Gửi header Authorization: Bearer <token>.");

  let payload;
  try {
    payload = jwt.verify(match[1], process.env.JWT_SECRET);
  } catch (err) {
    return err.name === "TokenExpiredError"
      ? fail(res, 401, "TOKEN_EXPIRED", "Access token đã hết hạn. Vui lòng đăng nhập lại.")
      : fail(res, 401, "INVALID_TOKEN", "Access token không hợp lệ.");
  }

  if (!payload || !isObjectId(payload.sub)) {
    return fail(res, 401, "INVALID_TOKEN", "Access token không hợp lệ.");
  }

  const user = await User.findById(payload.sub);
  if (!user || user.status !== "active") {
    return fail(res, 401, "INVALID_TOKEN", "Phiên đăng nhập không còn hiệu lực.");
  }

  req.user = user;
  next();
}

module.exports = { authenticate };
