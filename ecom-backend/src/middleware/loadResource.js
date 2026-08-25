const ApiError = require("../utils/ApiError");

const loadResource = (Model, param = "id") => {
  return async (req, res, next) => {
    const resourceId = req.params[param];

    if (!resourceId) {
      return next(new ApiError(400, "Resource ID is required"));
    }

    const resource = await Model.findById(resourceId);

    if (!resource) {
      return next(new ApiError(404, "Resource not found"));
    }

    req.resource = resource;

    next();
  };
};

module.exports = loadResource;