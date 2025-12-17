const mongoose = require('mongoose');

const smartLoginSchema = new mongoose.Schema(
  {
    api_key: { type: String, required: true },
    secret_key: { type: String, required: true },
    clientcode: { type: String, required: true },
    password: { type: String, required: true },
    totpsecret: { type: String, required: true },
    state: { type: String, required: true },

    status: { type: Boolean, default: null },
    message: { type: String, default: null },
    errorcode: { type: String, default: null },

    jwtToken: { type: String, default: null },
    refreshToken: { type: String, default: null },
    feedToken: { type: String, default: null },
    name: { type: String, default: null },

    // 👇 NEW: link to User
    user: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
  },
  { timestamps: true }
);

module.exports = mongoose.model('SmartLogin', smartLoginSchema);
