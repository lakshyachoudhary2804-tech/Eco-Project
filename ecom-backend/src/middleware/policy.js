const ApiError = require("../utils/ApiError");

const POLICIES = {
  User: {
    read: (user, resource) =>
      user.role === "admin" ||
      String(resource._id) === String(user._id),
  },

  Product: {
    update: (user, resource) =>
      user.role === "admin" ||
      String(resource.seller) === String(user._id),

    delete: (user, resource) =>
      user.role === "admin" ||
      String(resource.seller) === String(user._id),
  },
};

const policy = (action, model) => {
  return (req, res, next) => {
    const modelPolicies = POLICIES[model];

    if (!modelPolicies || !modelPolicies[action]) {
      return next(
        new ApiError(403, "Policy not defined")
      );
    }

    const result = modelPolicies[action](
      req.user,
      req.resource
    );

    if (result !== true) {
      return next(
        new ApiError(
          403,
          typeof result === "string"
            ? result
            : "Forbidden"
        )
      );
    }

    next();
  };
};

module.exports = policy; 