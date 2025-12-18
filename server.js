// server.js
require("dotenv").config();
const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken"); // ✅ NEW
const connectDB = require("./config/db");
const User = require("./models/User");
const createRedisClient = require("./config/redis");
const transporter = require("./config/mailer");
const SmartLogin = require("./models/SmartLogin"); // ✅ NEW
const cors = require("cors");
const auth = require("./middleware/auth");


const app = express();

app.use(express.json());
app.use(
  cors({
    origin: "http://localhost:5173",   // your React dev URL
  })
);

const PORT = process.env.PORT || 4000;

// Middleware
app.use(express.json());

// Connect DB
connectDB();

// Connect Redis
const redisClient = createRedisClient();

(async () => {
    try {
        await redisClient.connect();
    } catch (err) {
        console.error("Redis connection failed:", err);
    }
})();

// ------------- Helper functions -------------

// 4-digit OTP generator
const generateOtp = () => {
    return Math.floor(1000 + Math.random() * 9000).toString(); // 4-digit string
};

// ✅ JWT generator
const generateToken = (user) => {
    return jwt.sign(
        { id: user._id, email: user.email }, // payload
        process.env.JWT_SECRET, // secret
        { expiresIn: process.env.JWT_EXPIRES_IN || "1h" } // expiry
    );
};

const sendRegistrationOtp = async (email) => {
    const otp = generateOtp();
    const key = `otp:${email}`;
    const ttlSeconds = 5 * 60; // 5 minutes

    // 1) Save OTP in Redis with expiry
    await redisClient.set(key, otp, { EX: ttlSeconds });

    // 2) Send email directly via Nodemailer (Mailtrap)
    await transporter.sendMail({
        from: process.env.MAIL_FROM,
        to: email,
        subject: "Your Registration OTP",
        text: `Your 4-digit OTP is ${otp}. It will expire in 5 minutes.`,
        html: `<p>Your 4-digit OTP is <b>${otp}</b>. It will expire in 5 minutes.</p>`,
    });

    console.log("✅ OTP sent to:", email, "OTP:", otp);
    return otp; // only for logging/debug; not sent to frontend
};

// ------------- REGISTER API -------------

app.post("/register", async (req, res) => {
    try {
        const { name, email, password } = req.body || {};

        if (!name || !email || !password) {
            return res.status(400).json({ message: "All fields required" });
        }

        // Check if user already exists
        const existingUser = await User.findOne({ email });
        if (existingUser) {
            return res.status(400).json({ message: "Email already exists" });
        }

        // Hash password
        const hashedPassword = await bcrypt.hash(password, 10);

        // Create user in MongoDB (unverified initially)
        const user = await User.create({
            name,
            email,
            password: hashedPassword,
            isVerified: false,
        });

        // Generate & send OTP via Redis + mail
        await sendRegistrationOtp(email);

        return res.status(201).json({
            message: "User registered successfully. 4-digit OTP sent to your email.",
            user: {
                id: user._id,
                name: user.name,
                email: user.email,
                isVerified: user.isVerified,
            },
        });
    } catch (error) {
        console.error("Register Error:", error);
        return res.status(500).json({ message: "Server Error" });
    }
});

// ------------- VERIFY OTP API -------------

app.post("/verify-otp", async (req, res) => {
    try {
        const { email, otp } = req.body || {};

        if (!email || !otp) {
            return res.status(400).json({ message: "Email & OTP required" });
        }

        const key = `otp:${email}`;
        const storedOtp = await redisClient.get(key);

        if (!storedOtp) {
            return res
                .status(400)
                .json({ message: "OTP has expired. Please request a new OTP." });
        }

        if (storedOtp !== otp) {
            return res.status(400).json({ message: "Invalid OTP" });
        }

        // Mark user as verified in MongoDB
        await User.updateOne({ email }, { $set: { isVerified: true } });

        // Delete OTP from Redis after success
        await redisClient.del(key);

        return res.status(200).json({ message: "OTP verified successfully" });
    } catch (error) {
        console.error("Verify OTP Error:", error);
        return res.status(500).json({ message: "Server Error" });
    }
});

// ------------- LOGIN API -------------

app.post("/login", async (req, res) => {
    try {
        const { email, password } = req.body || {};

        if (!email || !password) {
            return res.status(400).json({ message: "Email & Password required" });
        }

        const user = await User.findOne({ email });
        if (!user) return res.status(400).json({ message: "Invalid credentials" });

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch)
            return res.status(400).json({ message: "Invalid credentials" });

        // Optional: block login until verified
        // if (!user.isVerified) {
        //   return res.status(403).json({ message: 'Please verify your email with OTP' });
        // }

        // ✅ Generate JWT token
        const token = generateToken(user);

        return res.status(200).json({
            message: "Login successful",
            token, // ✅ send JWT to client
            user: {
                id: user._id,
                name: user.name,
                email: user.email,
                isVerified: user.isVerified,
            },
        });
    } catch (error) {
        console.error("Login Error:", error);
        return res.status(500).json({ message: "Server Error" });
    }
});

// ------------- SMART LOGIN DATA API -------------

app.post("/smart-login-data", auth, async (req, res) => {
  try {
    const { api_key, secret_key, clientcode, password, totpsecret, state } =
      req.body || {};

    if (
      !api_key ||
      !secret_key ||
      !clientcode ||
      !password ||
      !totpsecret ||
      !state
    ) {
      return res.status(400).json({
        message:
          "api_key, secret_key, clientcode, password, totpsecret, state are required",
      });
    }

    // 🔍 1) Check if this Angel account already exists for this user
    let existing = await SmartLogin.findOne({
      user: req.userId,
      clientcode,
      api_key,
    });

    // ✅ CASE A: Record already exists → just update fields, keep tokens
    if (existing) {
      console.log("♻️ Existing SmartLogin found. Updating fields only...");

      existing.secret_key = secret_key;
      existing.password = password;
      existing.totpsecret = totpsecret;
      existing.state = state;

      const updated = await existing.save();

      const safeDoc = updated.toObject();
      delete safeDoc.password;
      delete safeDoc.secret_key;
      delete safeDoc.totpsecret;

      return res.status(200).json({
        message:
          "Smart login account updated (tokens already refreshed via GET API)",
        mode: "update-only",
        data: safeDoc,
      });
    }

    // ✅ CASE B: No existing record → create new + full Angel login
    console.log(
      "🆕 No existing SmartLogin. Creating record & doing full Angel login..."
    );

    const payload = {
      api_key,
      secret_key,
      clientcode,
      password,
      totpsecret,
      state,
      user: req.userId, // link to logged-in user
    };

    const savedDoc = await SmartLogin.create(payload);
    console.log("📦 Smart Login Payload saved:", savedDoc._id);

    // Full Angel login → will populate jwtToken, refreshToken, feedToken in DB
    const angelResponse = await angellogin(savedDoc);

    const finalDoc = angelResponse.data || savedDoc;

    const safeDoc = finalDoc.toObject();
    delete safeDoc.password;
    delete safeDoc.secret_key;
    delete safeDoc.totpsecret;

    return res.status(201).json({
      message: "Smart login data stored & tokens generated successfully",
      mode: "full-login",
      data: safeDoc,
    });
  } catch (error) {
    console.error("Smart Login Data Error:", error);
    return res.status(500).json({ message: "Server Error" });
  }
});



const axios = require("axios");
const { TOTP } = require("totp-generator"); // keep this as you have

async function getTOTP(secret) {
    const { otp } = await TOTP.generate(secret); // as per your lib docs
    return otp;
}

// ⭐ Function to handle Angel One Login
async function angellogin(loginData) {
    try {
        if (!loginData.totpsecret) {
            console.error("❌ totpsecret missing in loginData");
            return {
                status: "error",
                message: "totpsecret is required to generate TOTP",
            };
        }

        // 🔐 Generate TOTP
        const otp = await getTOTP(loginData.totpsecret);
        // console.log('🎯 Generated TOTP:', otp);

        // 👇 Build request body using generated TOTP
        const body = {
            clientcode: loginData.clientcode,
            password: loginData.password,
            totp: otp,
            state: loginData.state || "live",
        };

        const config = {
            method: "post",
            maxBodyLength: Infinity,
            url: "https://apiconnect.angelone.in/rest/auth/angelbroking/user/v1/loginByPassword",
            headers: {
                "Content-Type": "application/json",
                Accept: "application/json",
                "X-UserType": "USER",
                "X-SourceID": "WEB",
                "X-ClientLocalIP": "CLIENT_LOCAL_IP",
                "X-ClientPublicIP": "CLIENT_PUBLIC_IP",
                "X-MACAddress": "MAC_ADDRESS",
                "X-PrivateKey": loginData.api_key || "gyKptMgE",
            },
            data: JSON.stringify(body),
        };

        // console.log("➡ Sending to Angel One with body:", body);

        // 🔥 Real API call
        const response = await axios.request(config);
        // console.log("✅ Angel Response:", response.data);

        // Expected shape:
        // {
        //   status: true,
        //   message: 'SUCCESS',
        //   errorcode: '',
        //   data: { jwtToken, refreshToken, feedToken, state }
        // }
        const angel = response.data || {};
        const tokens = angel.data || {};

        // 🔑 Add api_key into tokens so getFullname can use it
        tokens.api_key = loginData.api_key;

        // 👇 Now pass jwtToken + api_key to getFullname
        const fullname = await getFullname(tokens);

        // 🗄️ Update same SmartLogin record with tokens
        const updatedDoc = await SmartLogin.findByIdAndUpdate(
            loginData._id,
            {
                status: angel.status,
                message: angel.message,
                errorcode: angel.errorcode || "",
                jwtToken: tokens.jwtToken,
                refreshToken: tokens.refreshToken,
                feedToken: tokens.feedToken,
                state: tokens.state || loginData.state,
                name : fullname
            },
            { new: true } // return updated doc
        );

        return {
            status: "success",
            message: "Angel login executed & tokens stored",
            data: updatedDoc,

        };
    } catch (error) {
        console.error(
            "❌ Angel Login Error:",
            error.response?.data || error.message
        );

        // Optional: store failure info as well
        await SmartLogin.findByIdAndUpdate(
            loginData._id,
            {
                status: false,
                message: error.response?.data?.message || error.message,
                errorcode: error.response?.data?.errorcode || null,
            },
            { new: true }
        );

        return {
            status: "error",
            message: "Angel login failed",
            error: error.response?.data || error.message,
        };
    }
}

async function getTOTP(secret) {
    const { otp, expires } = await TOTP.generate(secret);
    return otp;
}

async function getFullname(params) {
  const axios = require("axios");

  console.log("kunj jwtToken:", params.jwtToken);
  console.log("kunj api_key:", params.api_key);

  let config = {
    method: "get",
    maxBodyLength: Infinity,
    url: "https://apiconnect.angelone.in/rest/secure/angelbroking/user/v1/getProfile",
    headers: {
      // ✅ Dynamic JWT from Angel login response
      Authorization: `Bearer ${params.jwtToken}`,

      "Content-Type": "application/json",
      Accept: "application/json",
      "X-UserType": "USER",
      "X-SourceID": "WEB",
      "X-ClientLocalIP": "CLIENT_LOCAL_IP",
      "X-ClientPublicIP": "CLIENT_PUBLIC_IP",
      "X-MACAddress": "MAC_ADDRESS",

      // ✅ Dynamic X-PrivateKey (same api_key you sent in /smart-login-data)
      "X-PrivateKey": params.api_key,
    },
  };

  try {
    const response = await axios.request(config);
    console.log("👤 Profile:", JSON.stringify(response.data.data.name));
    return response.data.data.name;
  } catch (error) {
    console.log("getFullname error:", error.response?.data || error.message);
    return null;
  }
}

// 👉 Get all smart login accounts
app.get("/smart-login-data", auth, async (req, res) => {
  try {
    const accounts = await SmartLogin.find({ user: req.userId }) // 👈 filter by user
      .sort({ createdAt: -1 });

    return res.status(200).json({ data: accounts });
  } catch (error) {
    console.error("Get Smart Login Data Error:", error);
    return res.status(500).json({ message: "Server Error" });
  }
});



// 👉 Delete one smart login account
app.delete("/smart-login-data/:id", auth, async (req, res) => {
  try {
    const { id } = req.params;

    const deleted = await SmartLogin.findOneAndDelete({
      _id: id,
      user: req.userId,   // 👈 only own record
    });

    if (!deleted) {
      return res.status(404).json({ message: "Account not found" });
    }

    return res.status(200).json({ message: "Account deleted successfully" });
  } catch (error) {
    console.error("Delete Smart Login Data Error:", error);
    return res.status(500).json({ message: "Server Error" });
  }
});

// 👉 Update an account (partial)
app.put("/smart-login-data/:id", auth, async (req, res) => {
  try {
    const { id } = req.params;
    const updates = req.body || {};

    const updated = await SmartLogin.findOneAndUpdate(
      { _id: id, user: req.userId }, // 👈 filter with user
      updates,
      { new: true }
    );

    if (!updated) {
      return res.status(404).json({ message: "Account not found" });
    }

    return res.status(200).json({
      message: "Account updated successfully",
      data: updated,
    });
  } catch (error) {
    console.error("Update Smart Login Data Error:", error);
    return res.status(500).json({ message: "Server Error" });
  }
});

// GET /smart-login-data/:id  → fetch one document by _id
app.get("/smart-login-data/:id", auth, async (req, res) => {
  try {
    const { id } = req.params;

    const doc = await SmartLogin.findById(id);
    if (!doc) {
      return res.status(404).json({
        message: "Smart login data not found",
      });
    }

    const refreshResult = await refreshAngelTokens(doc);

    const finalDoc =
      refreshResult.status === "success" ? refreshResult.data : doc;

    const safeDoc = finalDoc.toObject();
    delete safeDoc.password;
    delete safeDoc.secret_key;
    delete safeDoc.totpsecret;

    return res.status(200).json({
      message:
        refreshResult.status === "success"
          ? "Smart login data retrieved & tokens refreshed successfully"
          : "Smart login data retrieved (refresh failed or skipped)",
      mode: refreshResult.mode, // 👈 "refresh" | "full-login" | "refresh-error"...
      data: safeDoc,
    });
  } catch (error) {
    console.error("Get Smart Login Data Error:", error);
    return res.status(500).json({ message: "Server Error" });
  }
});


// ⭐ Refresh AngelOne tokens using values from SmartLogin document
async function refreshAngelTokens(loginDoc) {
  try {
    if (!loginDoc.refreshToken || !loginDoc.jwtToken || !loginDoc.api_key) {
      return {
        status: "error",
        message: "refreshToken / jwtToken / api_key missing on SmartLogin doc",
        mode: "refresh-error",
      };
    }

    const data = {
      refreshToken: loginDoc.refreshToken, // use existing refreshToken
    };

    const config = {
      method: "post",
      maxBodyLength: Infinity,
      url: "https://apiconnect.angelone.in/rest/auth/angelbroking/jwt/v1/generateTokens",
      headers: {
        Authorization: `Bearer ${loginDoc.jwtToken}`, // old Angel JWT
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-UserType": "USER",
        "X-SourceID": "WEB",
        "X-ClientLocalIP": "CLIENT_LOCAL_IP",
        "X-ClientPublicIP": "CLIENT_PUBLIC_IP",
        "X-MACAddress": "MAC_ADDRESS",
        "X-PrivateKey": loginDoc.api_key,
      },
      data: JSON.stringify(data),
    };

    const response = await axios.request(config);
    console.log("🔁 Refresh Response:", response.data);

    const angel = response.data || {};
    const tokens = angel.data || {};

    // 👀 Angel sometimes uses `status`, sometimes `success`
    const rawStatus = angel.status;
    const rawSuccess = angel.success;
    const isOk = rawStatus === true || rawSuccess === true;
    const isFail = rawStatus === false || rawSuccess === false;

    // 🚩 1) Invalid Token => refresh token/jwtToken dead => FULL LOGIN
    const isInvalidToken =
      isFail &&
      (angel.errorCode === "AG8001" ||
        /invalid token/i.test(angel.message || ""));

    if (isInvalidToken) {
      console.log(
        "⚠️ Angel says 'Invalid Token' (AG8001). Falling back to FULL Angel login..."
      );

      // 💥 Full login using saved password + totpsecret
      const fullLoginResult = await angellogin(loginDoc);

      return {
        status: "success",
        message:
          "Refresh token / jwtToken invalid; performed full login and recreated tokens",
        data: fullLoginResult.data,
        mode: "full-login",
      };
    }

    // 🚩 2) Other failure from Angel (no tokens, generic error)
    if (!isOk || !tokens.jwtToken) {
      await SmartLogin.findByIdAndUpdate(
        loginDoc._id,
        {
          status: false,
          message: angel.message || "Angel refresh failed",
          errorcode: angel.errorcode || angel.errorCode || "",
        },
        { new: true }
      );

      return {
        status: "error",
        message: angel.message || "Angel refresh failed",
        error: angel,
        mode: "refresh-error",
      };
    }

    // ✅ 3) SUCCESS path → update ALL Angel tokens
    const updatedDoc = await SmartLogin.findByIdAndUpdate(
      loginDoc._id,
      {
        jwtToken: tokens.jwtToken || loginDoc.jwtToken,
        refreshToken: tokens.refreshToken || loginDoc.refreshToken,
        feedToken: tokens.feedToken || loginDoc.feedToken,
        state: tokens.state ?? loginDoc.state,
        status: true,
        message: angel.message,
        errorcode: angel.errorcode || angel.errorCode || "",
      },
      { new: true }
    );

    return {
      status: "success",
      message: "Tokens refreshed successfully",
      data: updatedDoc,
      mode: "refresh",
    };
  } catch (error) {
    const errData = error.response?.data;
    console.error("❌ Refresh Tokens Error:", errData || error.message);

    await SmartLogin.findByIdAndUpdate(
      loginDoc._id,
      {
        status: false,
        message: errData?.message || error.message,
        errorcode: errData?.errorcode || errData?.errorCode || "",
      },
      { new: true }
    );

    return {
      status: "error",
      message: "JWT token refresh failed",
      error: errData || error.message,
      mode: "refresh-exception",
    };
  }
}

// 🔄 Refresh Angel tokens for a specific smart-login user
app.post("/smart-login-data/:id/refresh-tokens", auth, async (req, res) => {
  try {
    const { id } = req.params;

    // ensure the doc belongs to the logged-in user
    const doc = await SmartLogin.findOne({ _id: id, user: req.userId });
    if (!doc) {
      return res
        .status(404)
        .json({ message: "Smart login account not found for this user" });
    }

    const refreshResult = await refreshAngelTokens(doc);

    const finalDoc =
      refreshResult.status === "success" ? refreshResult.data : doc;

    const safeDoc = finalDoc.toObject();
    delete safeDoc.password;
    delete safeDoc.secret_key;
    delete safeDoc.totpsecret;

    return res.status(200).json({
      message:
        refreshResult.status === "success"
          ? "Tokens refreshed successfully"
          : "Token refresh failed",
      mode: refreshResult.mode, // "refresh" | "full-login" | ...
      data: safeDoc,
    });
  } catch (error) {
    console.error("Refresh Smart Login Tokens Error:", error);
    return res.status(500).json({ message: "Server Error" });
  }
});

// account trading summary
app.get("/holdings/:id", auth, async (req, res) => {
  try {
    const { id } = req.params;

    // 1️⃣ Find the SmartLogin account
    const account = await SmartLogin.findOne({
      _id: id,
      user: req.userId, // user can only access own account
    });

    if (!account) {
      return res.status(404).json({ message: "Account not found" });
    }

    // 2️⃣ Prepare Angel API request
    const config = {
      method: "get",
      maxBodyLength: Infinity,
      url: "https://apiconnect.angelone.in/rest/secure/angelbroking/user/v1/getRMS",
      headers: {
        Authorization: `Bearer ${account.jwtToken}`,
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-UserType": "USER",
        "X-SourceID": "WEB",
        "X-ClientLocalIP": "CLIENT_LOCAL_IP",
        "X-ClientPublicIP": "CLIENT_PUBLIC_IP",
        "X-MACAddress": "MAC_ADDRESS",
        "X-PrivateKey": account.api_key,
      },
    };

    // 3️⃣ Call Angel One RMS API
    const response = await axios.request(config);

    // 4️⃣ Send response to frontend
    return res.status(200).json({
      status: true,
      message: "Holding data fetched",
      data: response.data.data,
    });
  } catch (error) {
    console.error("Holdings error:", error.response?.data || error.message);
    return res.status(500).json({
      status: false,
      message: "Failed to fetch holding data",
      error: error.response?.data || error.message,
    });
  }
});

// 📌 GET - Account Holdings
app.get("/holdings/:id", auth, async (req, res) => {
  try {
    const { id } = req.params;

    // 1️⃣ Find the SmartLogin account belonging to logged-in user
    const account = await SmartLogin.findOne({
      _id: id,
      user: req.userId, // ensure user can only access own data
    });

    if (!account) {
      return res.status(404).json({ message: "Account not found" });
    }

    // 2️⃣ Prepare Angel One Holdings API request config
    const config = {
      method: "get",
      maxBodyLength: Infinity,
      url: "https://apiconnect.angelone.in/rest/secure/angelbroking/portfolio/v1/getHolding",
      headers: {
        Authorization: `Bearer ${account.jwtToken}`, // stored JWT from login
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-UserType": "USER",
        "X-SourceID": "WEB",
        "X-ClientLocalIP": "CLIENT_LOCAL_IP",
        "X-ClientPublicIP": "CLIENT_PUBLIC_IP",
        "X-MACAddress": "MAC_ADDRESS",
        "X-PrivateKey": account.api_key, // from DB
      },
    };

    // 3️⃣ Call Angel One Holdings API
    const response = await axios.request(config);

    // 4️⃣ Return holdings to frontend
    return res.status(200).json({
      status: true,
      message: "Holdings fetched successfully",
      data: response.data.data, // array of holdings
    });

  } catch (error) {
    console.error("Holdings error:", error.response?.data || error.message);

    return res.status(500).json({
      status: false,
      message: "Failed to fetch holdings",
      error: error.response?.data || error.message,
    });
  }
});

// GET Stock Holdings (Portfolio - NEW getAllHolding)
app.get("/holding-stock/:id", auth, async (req, res) => {
  try {
    const accId = req.params.id;
    console.log("📌 /holding-stock called for id:", accId);

    const account = await SmartLogin.findById(accId);
    if (!account) {
      return res.status(404).json({ message: "Account not found" });
    }

    if (!account.jwtToken) {
      return res.status(400).json({ message: "Token expired — refresh first" });
    }

    const config = {
      method: "get",
      maxBodyLength: Infinity,
      url: "https://apiconnect.angelone.in/rest/secure/angelbroking/portfolio/v1/getAllHolding",
      headers: {
        Authorization: `Bearer ${account.jwtToken}`,
        Accept: "application/json",
        "Content-Type": "application/json",
        "X-UserType": "USER",
        "X-SourceID": "WEB",
        "X-ClientLocalIP": "CLIENT_LOCAL_IP",
        "X-ClientPublicIP": "CLIENT_PUBLIC_IP",
        "X-MACAddress": "MAC_ADDRESS",
        "X-PrivateKey": account.api_key,
      },
    };

    console.log("📡 Fetching Stock Holdings (getAllHolding) from Angel...");

    const response = await axios.request(config);

    console.log("📥 Angel getAllHolding Response:", response.data);

    const angelData = response.data?.data || {};

    return res.status(200).json({
      status: true,
      message: "Stock holdings fetched successfully",
      holdings: angelData.holdings || [],
      summary: angelData.totalholding || {},
    });

  } catch (err) {
    console.error("❌ Stock holdings error:", err.response?.data || err.message);

    return res.status(500).json({
      status: false,
      message: "Failed to fetch stock holdings",
      error: err.response?.data || err.message,
    });
  }
});

app.get("/order-book/:id", auth, async (req, res) => {
  try {
    const accId = req.params.id;
    console.log("📌 /order-book called for id:", accId);

    const account = await SmartLogin.findById(accId);

    if (!account) {
      return res.status(404).json({ message: "Account not found" });
    }

    if (!account.jwtToken) {
      return res.status(400).json({ message: "Token expired — refresh first" });
    }

    const config = {
      method: "get",
      url: "https://apiconnect.angelone.in/rest/secure/angelbroking/order/v1/getOrderBook",
      headers: {
        Authorization: `Bearer ${account.jwtToken}`,
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-UserType": "USER",
        "X-SourceID": "WEB",
        "X-ClientLocalIP": "CLIENT_LOCAL_IP",
        "X-ClientPublicIP": "CLIENT_PUBLIC_IP",
        "X-MACAddress": "MAC_ADDRESS",
        "X-PrivateKey": account.api_key,
      },
    };

    console.log("📡 Fetching Order Book from Angel...");

    const response = await axios.request(config);

    console.log("📥 Angel Order Book Response:", response.data);

    // ✅ SUCCESS RESPONSE
    return res.status(200).json({
      status: true,
      message: "Order book fetched successfully",
      data: response.data.data || [],
    });

  } catch (err) {
    console.error(
      "❌ Order book error:",
      err.response?.data || err.message
    );

    // ⚠️ Angel rate-limit / auth errors
    if (err.response?.status === 401) {
      return res.status(401).json({
        message: "Session expired. Please refresh token.",
      });
    }

    return res.status(500).json({
      message: "Failed to fetch order book",
      error: err.response?.data || err.message,
    });
  }
});

// MODIFY ORDER
app.post("/modify-order/:id", auth, async (req, res) => {
  try {
    const accId = req.params.id;
    const body = req.body;

    console.log("📌 /modify-order called for account:", accId);
    console.log("📦 Modify Order Payload:", body);

    const account = await SmartLogin.findById(accId);

    if (!account) {
      return res.status(404).json({ message: "Account not found" });
    }

    if (!account.jwtToken) {
      return res.status(400).json({
        message: "Token expired — refresh first",
      });
    }

    // ✅ Angel Modify Order config
    const config = {
      method: "post",
      url: "https://apiconnect.angelone.in/rest/secure/angelbroking/order/v1/modifyOrder",
      headers: {
        Authorization: `Bearer ${account.jwtToken}`,
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-UserType": "USER",
        "X-SourceID": "WEB",
        "X-ClientLocalIP": "CLIENT_LOCAL_IP",
        "X-ClientPublicIP": "CLIENT_PUBLIC_IP",
        "X-MACAddress": "MAC_ADDRESS",
        "X-PrivateKey": account.api_key,
      },
      data: body,
    };

    console.log("📡 Sending modify order request to Angel...");

    const response = await axios.request(config);

    console.log("📥 Angel Modify Order Response:", response.data);

    // ✅ SUCCESS RESPONSE
    return res.status(200).json({
      status: true,
      message: "Order modified successfully",
      data: response.data.data,
    });

  } catch (err) {
    console.error(
      "❌ Modify order error:",
      err.response?.data || err.message
    );

    // ⚠️ Token / auth issue
    if (err.response?.status === 401) {
      return res.status(401).json({
        message: "Session expired. Please refresh token.",
      });
    }

    return res.status(500).json({
      message: "Failed to modify order",
      error: err.response?.data || err.message,
    });
  }
});

app.post("/cancel-order/:id", auth, async (req, res) => {
  try {
    const accId = req.params.id;
    const { variety, orderid, symboltoken, exchange } = req.body;

    console.log("📌 Cancel order called:", accId);

    if (!orderid || !variety || !symboltoken || !exchange) {
      return res.status(400).json({
        message:
          "Missing required fields (orderid, variety, symboltoken, exchange)",
      });
    }

    const account = await SmartLogin.findById(accId);
    if (!account || !account.jwtToken) {
      return res.status(401).json({ message: "Angel token expired" });
    }

    const payload = { variety, orderid, symboltoken, exchange };
    console.log("🧪 ANGEL CANCEL PAYLOAD:", payload);

    const response = await axios.post(
      "https://apiconnect.angelone.in/rest/secure/angelbroking/order/v1/cancelOrder",
      payload,
      {
        headers: {
          Authorization: `Bearer ${account.jwtToken}`,
          "Content-Type": "application/json",
          Accept: "application/json",
          "X-UserType": "USER",
          "X-SourceID": "WEB",
          "X-ClientLocalIP": "CLIENT_LOCAL_IP",
          "X-ClientPublicIP": "CLIENT_PUBLIC_IP",
          "X-MACAddress": "MAC_ADDRESS",
          "X-PrivateKey": account.api_key,
        },
      }
    );

    return res.json({ status: true, data: response.data });
  } catch (err) {
  console.error("❌ ANGEL CANCEL ERROR:", err.response?.data || err.message);

  // ❗ Do NOT return HTTP 500 for Angel business errors
  return res.status(200).json({
    status: false,
    message:
      err.response?.data?.message ||
      "Order cannot be cancelled (already processed)",
    angelError: err.response?.data,
  });
}
});

// Place Order API (Angel One)
app.post("/place-order/:id", auth, async (req, res) => {
  try {
    const accId = req.params.id;

    const {
      exchange,
      tradingsymbol,
      quantity,
      disclosedquantity,
      transactiontype,
      ordertype,
      variety,
      producttype,
      scripconsent,
      symboltoken,
      duration,
      price,
    } = req.body;

    console.log("📌 Place order called for:", accId);

    // ✅ Basic validation
    if (
      !exchange ||
      !tradingsymbol ||
      !quantity ||
      !transactiontype ||
      !ordertype ||
      !variety ||
      !producttype ||
      !symboltoken ||
      !duration
    ) {
      return res.status(400).json({
        message: "Missing required order fields",
      });
    }

    // 🔍 Fetch account
    const account = await SmartLogin.findById(accId);

    if (!account || !account.jwtToken) {
      return res.status(401).json({
        message: "Angel token expired — refresh first",
      });
    }

    // 🧾 Angel One payload
    const payload = {
      exchange,
      tradingsymbol,
      quantity,
      disclosedquantity: disclosedquantity ?? 0,
      transactiontype,
      ordertype,
      variety,
      producttype,
      scripconsent: scripconsent || "yes",
      symboltoken,
      duration,
      ...(ordertype === "LIMIT" ? { price } : {}),
    };

    console.log("🧪 ANGEL PLACE ORDER PAYLOAD:", payload);

    // 🚀 Call Angel One API
    const response = await axios.post(
      "https://apiconnect.angelone.in/rest/secure/angelbroking/order/v1/placeOrder",
      payload,
      {
        headers: {
          Authorization: `Bearer ${account.jwtToken}`,
          "Content-Type": "application/json",
          Accept: "application/json",
          "X-UserType": "USER",
          "X-SourceID": "WEB",
          "X-ClientLocalIP": "CLIENT_LOCAL_IP",
          "X-ClientPublicIP": "CLIENT_PUBLIC_IP",
          "X-MACAddress": "MAC_ADDRESS",
          "X-PrivateKey": account.api_key,
        },
      }
    );

    console.log("✅ Angel Place Order Response:", response.data);

    // 🎯 Success response
    return res.status(200).json({
      status: true,
      message: "Order placed successfully",
      data: response.data.data,
    });

  } catch (err) {
    console.error(
      "❌ Place order error:",
      err.response?.data || err.message
    );

    // Token / auth issue
    if (err.response?.status === 401) {
      return res.status(401).json({
        message: "Session expired. Please refresh token.",
      });
    }

    return res.status(500).json({
      message: "Failed to place order",
      error: err.response?.data || err.message,
    });
  }
});

// ------------- GET CURRENT USER (ME) -------------

app.get("/api/auth/me", auth, async (req, res) => {
  try {
    // req.userId comes from auth middleware
    const user = await User.findById(req.userId).select("-password");

    if (!user) {
      return res.status(404).json({ message: "User not found" });
    }

    return res.status(200).json({
      status: true,
      user,
    });
  } catch (error) {
    console.error("GET /api/auth/me error:", error);
    return res.status(500).json({ message: "Server Error" });
  }
});


// ------------- Start server -------------

app.listen(PORT, () => {
    console.log(` Server running at http://localhost:${PORT}`);
});
