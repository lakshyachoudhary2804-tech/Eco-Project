const express = require("express");

const {
  register,
  login,
  getMe,
  refreshAccessToken,
  logout,
  changePassword,
} = require("../controllers/authController");

const { authRateLimiter } = require("../middleware/rateLimiter");
const authorize = require("../middleware/authorize");
const authenticate = require("../middleware/authenticate");
const router = express.Router();

router.post("/register", authRateLimiter, register);
router.post("/login", authRateLimiter, login);
router.get("/me", authenticate, getMe);
router.get(
  "/admin-test",
  authenticate,
  authorize("admin"),
  (req, res) => {
    res.json({
      success: true,
      message: "Admin access granted",
    });

  }
);
router.post("/refresh", refreshAccessToken);
router.post("/logout", logout);
router.patch(
  "/change-password",
  authenticate,
  changePassword
);

module.exports = router;