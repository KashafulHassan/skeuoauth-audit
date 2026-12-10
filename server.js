require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const session = require("express-session");
const path = require("path");

const authRoutes = require("./routes/auth");

const app = express();
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json());
const cookieParser = require("cookie-parser");
app.use(cookieParser());
app.use(express.urlencoded({ extended: false }));
app.use(express.static(path.join(__dirname, "public")));

// Sessions: httpOnly + sameSite cookies (fixes token theft via XSS and CSRF basics)
app.use(
  session({
    name: "sid",
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,   // JS cannot read the cookie
      sameSite: "lax",  // not sent on cross-site POSTs
      secure: false,    // set true when behind HTTPS
      maxAge: 1000 * 60 * 30,
    },
  })
);

// CSRF token endpoint + verification
const { issueToken, verifyToken } = require("./middleware/csrf");
app.get("/csrf", issueToken);
app.use("/api", verifyToken);

app.use("/api/auth", authRoutes);

app.listen(process.env.PORT || 3000, () =>
  console.log(`Server on http://localhost:${process.env.PORT || 3000}`)
);