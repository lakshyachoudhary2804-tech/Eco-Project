const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const User = require("../models/User");
const RefreshToken = require("../models/RefreshToken");

const ApiError = require("../utils/ApiError");
const ApiResponse = require("../utils/ApiResponse");
const asyncHandler = require("../utils/asyncHandler");

// =========================
// JWT HELPERS
// =========================

const generateAccessToken = (user) => {
  return jwt.sign(
    {
      _id: user._id,
      role: user.role,
    },
    process.env.ACCESS_TOKEN_SECRET,
    {
      expiresIn: process.env.ACCESS_TOKEN_EXPIRY,
    }
  );
};

const generateRefreshToken = (user) => {
  return jwt.sign(
    {
      _id: user._id,
    },
    process.env.REFRESH_TOKEN_SECRET,
    {
      expiresIn: process.env.REFRESH_TOKEN_EXPIRY,
    }
  );
};

// =========================
// REFRESH TOKEN HELPERS
// =========================

const hashToken = (token) => {
  return crypto.createHash("sha256").update(token).digest("hex");
};

const createRefreshSession = async (user, req, refreshToken) => {
  const tokenHash = hashToken(refreshToken);

  await RefreshToken.create({
    user: user._id,
    tokenHash,
    userAgent: req.get("user-agent"),
    ip: req.ip,
    expiresAt: new Date(
      Date.now() + 7 * 24 * 60 * 60 * 1000
    ),
  });
};

// =========================
// REGISTER
// =========================

const register = asyncHandler(async (req, res) => {
  const {
    name,
    email,
    password,
    role,
    shopName,
  } = req.body;

  if (!name || !email || !password) {
    throw new ApiError(
      400,
      "Name, email and password are required"
    );
  }

  // Only user and seller can register publicly
  const allowedRoles = ["user", "seller"];

  if (role && !allowedRoles.includes(role)) {
    throw new ApiError(
      400,
      "Invalid role. Allowed roles are user and seller"
    );
  }

  // Seller must provide shop name
  if (role === "seller" && !shopName) {
    throw new ApiError(
      400,
      "Shop name is required for a seller account"
    );
  }

  const existingUser = await User.findOne({
    email,
  });

  if (existingUser) {
    throw new ApiError(
      409,
      "User already exists"
    );
  }

  const user = await User.create({
    name,
    email,
    password,
    role: role || "user",
    ...(role === "seller" && {
      shopName,
    }),
  });

  const accessToken =
    generateAccessToken(user);

  const refreshToken =
    generateRefreshToken(user);

  await createRefreshSession(
    user,
    req,
    refreshToken
  );

  res
    .status(201)
    .cookie("refreshToken", refreshToken, {
      httpOnly: true,
      secure:
        process.env.NODE_ENV === "production",
      sameSite: "lax",
      maxAge:
        7 * 24 * 60 * 60 * 1000,
    })
    .json(
      new ApiResponse(
        201,
        {
          user: {
            id: user._id,
            name: user.name,
            email: user.email,
            role: user.role,
          },
          accessToken,
        },
        "User registered successfully"
      )
    );
});
// =========================
// LOGIN
// =========================

const login = asyncHandler(async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    throw new ApiError(
      400,
      "Email and password are required"
    );
  }

  const user = await User.findOne({ email }).select(
    "+password"
  );

  if (!user) {
    throw new ApiError(
      401,
      "Invalid email or password"
    );
  }

  const isPasswordValid =
    await user.comparePassword(password);

  if (!isPasswordValid) {
    throw new ApiError(
      401,
      "Invalid email or password"
    );
  }

  const accessToken = generateAccessToken(user);
  const refreshToken = generateRefreshToken(user);

  // Store hashed refresh token in MongoDB
  await createRefreshSession(
    user,
    req,
    refreshToken
  );

  res
    .status(200)
    .cookie("refreshToken", refreshToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      maxAge: 7 * 24 * 60 * 60 * 1000,
    })
    .json(
      new ApiResponse(
        200,
        {
          user: {
            id: user._id,
            name: user.name,
            email: user.email,
            role: user.role,
          },
          accessToken,
        },
        "Login successful"
      )
    );
});

// =========================
// GET CURRENT USER
// =========================

const getMe = asyncHandler(async (req, res) => {
  const user = await User.findById(
    req.user._id
  ).select("-password");

  if (!user) {
    throw new ApiError(
      404,
      "User not found"
    );
  }

  res.status(200).json(
    new ApiResponse(
      200,
      user,
      "User fetched successfully"
    )
  );
});

// =========================
// REFRESH ACCESS TOKEN
// =========================

const refreshAccessToken = asyncHandler(
  async (req, res) => {
    const refreshToken =
      req.cookies.refreshToken;

    if (!refreshToken) {
      throw new ApiError(
        401,
        "Refresh token is required"
      );
    }

    try {
      // Verify JWT signature and expiry
      const decoded = jwt.verify(
        refreshToken,
        process.env.REFRESH_TOKEN_SECRET
      );

      // Hash the received token
      const tokenHash = hashToken(refreshToken);

      // Find matching session in MongoDB
      const storedToken =
        await RefreshToken.findOne({
          tokenHash,
        });

      if (!storedToken) {
        throw new ApiError(
          401,
          "Invalid or reused refresh token"
        );
      }

      // Find user
      const user = await User.findById(
        storedToken.user
      );

      if (!user) {
        await RefreshToken.deleteOne({
          _id: storedToken._id,
        });

        throw new ApiError(
          401,
          "User no longer exists"
        );
      }

      // Delete old refresh token
      // This implements token rotation
      await RefreshToken.deleteOne({
        _id: storedToken._id,
      });

      // Generate new tokens
      const newAccessToken =
        generateAccessToken(user);

      const newRefreshToken =
        generateRefreshToken(user);

      // Store hash of new refresh token
      await createRefreshSession(
        user,
        req,
        newRefreshToken
      );

      // Send new refresh token cookie
      res
        .status(200)
        .cookie(
          "refreshToken",
          newRefreshToken,
          {
            httpOnly: true,
            secure:
              process.env.NODE_ENV ===
              "production",
            sameSite: "lax",
            maxAge:
              7 *
              24 *
              60 *
              60 *
              1000,
          }
        )
        .json(
          new ApiResponse(
            200,
            {
              accessToken:
                newAccessToken,
            },
            "Access token refreshed successfully"
          )
        );
    } catch (error) {
      if (error instanceof ApiError) {
        throw error;
      }

      throw new ApiError(
        401,
        "Invalid or expired refresh token"
      );
    }
  }
);

// =========================
// LOGOUT
// =========================

const logout = asyncHandler(async (req, res) => {
  const refreshToken =
    req.cookies.refreshToken;

  if (refreshToken) {
    const tokenHash =
      hashToken(refreshToken);

    // Remove session from MongoDB
    await RefreshToken.deleteOne({
      tokenHash,
    });
  }

  // Remove browser cookie
  res
    .clearCookie("refreshToken", {
      httpOnly: true,
      secure:
        process.env.NODE_ENV ===
        "production",
      sameSite: "lax",
    })
    .status(200)
    .json(
      new ApiResponse(
        200,
        null,
        "Logged out successfully"
      )
    );
});
const changePassword = asyncHandler(async (req, res) => {
  const { currentPassword, newPassword } = req.body;

  if (!currentPassword || !newPassword) {
    throw new ApiError(
      400,
      "Current password and new password are required"
    );
  }

  if (newPassword.length < 6) {
    throw new ApiError(
      400,
      "New password must be at least 6 characters"
    );
  }

  const user = await User.findById(req.user._id).select(
    "+password"
  );

  if (!user) {
    throw new ApiError(404, "User not found");
  }

  const isPasswordValid = await user.comparePassword(
    currentPassword
  );

  if (!isPasswordValid) {
    throw new ApiError(
      401,
      "Current password is incorrect"
    );
  }

  user.password = newPassword;

  await user.save();

  // Invalidate all existing refresh sessions
  await RefreshToken.deleteMany({
    user: user._id,
  });

  res
    .clearCookie("refreshToken", {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
    })
    .status(200)
    .json(
      new ApiResponse(
        200,
        null,
        "Password changed successfully. Please login again."
      )
    );
});
// =========================
// EXPORTS
// =========================

module.exports = {
  register,
  login,
  getMe,
  refreshAccessToken,
  logout,
  changePassword,
};