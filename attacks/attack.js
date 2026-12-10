
// Self-attack suite.
// Run with the server started and two accounts registered:
// attacker / Attacker!2345 (normal "user" role)
//
// Run using: npm run attack

const BASE = "http://localhost:3000";

let results = [];

// Store cookies between requests
let cookieJar = {};

function record(attack, expected, got, verdict) {
  results.push({ attack, expected, got, verdict });
}

function updateCookies(response) {
  const setCookie = response.headers.getSetCookie
    ? response.headers.getSetCookie()
    : [response.headers.get("set-cookie")].filter(Boolean);

  for (const cookie of setCookie) {
    const pair = cookie.split(";")[0];
    const separator = pair.indexOf("=");

    if (separator !== -1) {
      const name = pair.substring(0, separator);
      cookieJar[name] = pair.substring(separator + 1);
    }
  }
}

function getCookieHeader() {
  return Object.entries(cookieJar)
    .map(([name, value]) => `${name}=${value}`)
    .join("; ");
}

async function request(path, options = {}) {
  const headers = {
    ...(getCookieHeader() ? { Cookie: getCookieHeader() } : {}),
    ...options.headers,
  };

  const response = await fetch(BASE + path, {
    ...options,
    headers,
  });

  updateCookies(response);

  return {
    status: response.status,
    json: await response.json().catch(() => ({})),
  };
}

async function post(path, body, headers = {}) {
  return request(path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...headers,
    },
    body: JSON.stringify(body),
  });
}

async function get(path, headers = {}) {
  return request(path, { headers });
}

async function main() {
  console.log("\n========== AUTH SECURITY TESTS ==========\n");

  // 0. Get CSRF token and preserve cookies
  const csrfResponse = await get("/csrf");

  console.log("CSRF STATUS:", csrfResponse.status);
  console.log("CSRF RESPONSE:", csrfResponse.json);

  const csrf = csrfResponse.json.csrfToken;

  if (!csrf) {
    console.log("\nERROR: CSRF token was not returned.");
    console.log("Check your /csrf endpoint.");
    return;
  }

  const H = {
    "x-csrf-token": csrf,
  };

  console.log("\nCSRF TOKEN RECEIVED SUCCESSFULLY.");

  // 1. Broken access control: normal user hits admin endpoint
  const login = await post(
    "/api/auth/login",
    {
      username: "attacker",
      password: "Attacker!2345",
    },
    H
  );

  console.log("\nLOGIN STATUS:", login.status);
  console.log("LOGIN RESPONSE:", login.json);

  const jwt = login.json.token;

  if (!jwt) {
    console.log("\nERROR: Login did not return a JWT token.");
    console.log("Check your login credentials and login response.");
    return;
  }

  console.log("JWT RECEIVED SUCCESSFULLY.");

  let r = await get(
    "/api/auth/api2/admin/users",
    {
      Authorization: "Bearer " + jwt,
    }
  );

  record(
    "Broken access control (user -> admin API)",
    403,
    r.status,
    r.status === 403 ? "FIXED" : "VULNERABLE"
  );

  // 2. Tampered JWT: change role claim to admin
  const [h, p, s] = jwt.split(".");

  const forged =
    h +
    "." +
    Buffer.from(
      JSON.stringify({
        username: "attacker",
        role: "admin",
      })
    ).toString("base64url") +
    "." +
    s;

  r = await get(
    "/api/auth/api2/admin/users",
    {
      Authorization: "Bearer " + forged,
    }
  );

  record(
    "JWT tampering (role=admin, unsigned payload)",
    401,
    r.status,
    r.status === 401 ? "FIXED" : "VULNERABLE"
  );

  // 3. CSRF: POST without CSRF header
  r = await post(
    "/api/auth/login",
    {
      username: "admin",
      password: "wrong",
    }
  );

  record(
    "CSRF (missing CSRF header)",
    403,
    r.status,
    r.status === 403 ? "FIXED" : "VULNERABLE"
  );

  // 4. Weak password accepted?
  r = await post(
    "/api/auth/register",
    {
      username: "weaktest",
      password: "123",
    },
    H
  );

  record(
    "Weak password (123)",
    400,
    r.status,
    r.status === 400 ? "FIXED" : "VULNERABLE"
  );

  r = await post(
    "/api/auth/register",
    {
      username: "weaktest",
      password: "Password",
    },
    H
  );

  record(
    "Weak password (Password)",
    400,
    r.status,
    r.status === 400 ? "FIXED" : "VULNERABLE"
  );

  // 5. Username enumeration via registration
  r = await post(
    "/api/auth/register",
    {
      username: "admin",
      password: "Whatever!2345",
    },
    H
  );

  const enumSafe =
    r.status === 400 &&
    !/exists|taken/i.test(r.json.error || "");

  record(
    "Enumeration (register existing user)",
    "generic 400",
    r.status + " " + r.json.error,
    enumSafe ? "FIXED" : "VULNERABLE"
  );

  // 6. Username enumeration via login
  const noUser = await post(
    "/api/auth/login",
    {
      username: "ghost_user_xyz",
      password: "Whatever!2345",
    },
    H
  );

  const badPass = await post(
    "/api/auth/login",
    {
      username: "admin",
      password: "WrongPass!2345",
    },
    H
  );

  const sameMsg =
    noUser.json.error === badPass.json.error &&
    noUser.status === badPass.status;

  record(
    "Enumeration (login message equality)",
    "identical errors",
    `${noUser.status}/${badPass.status} "${noUser.json.error}"`,
    sameMsg ? "FIXED" : "VULNERABLE"
  );

  // 7. Privilege escalation via registration body
  r = await post(
    "/api/auth/register",
    {
      username: "escalate",
      password: "Escalate!2345",
      role: "admin",
    },
    H
  );

  const jlogin = await post(
    "/api/auth/login",
    {
      username: "escalate",
      password: "Escalate!2345",
    },
    H
  );

  let roleFixed = false;

  if (jlogin.json.token) {
    try {
      const payload = JSON.parse(
        Buffer.from(
          jlogin.json.token.split(".")[1],
          "base64url"
        ).toString()
      );

      roleFixed = payload.role !== "admin";
    } catch (error) {
      roleFixed = false;
    }
  }

  record(
    "Privilege escalation (role in register body)",
    "role=user",
    r.status,
    roleFixed ? "FIXED" : "VULNERABLE"
  );

  // Final results
  console.log("\n========== SECURITY TEST RESULTS ==========\n");

  console.table(results);

  const vulns = results.filter(
    (item) => item.verdict === "VULNERABLE"
  ).length;

  const fixed = results.filter(
    (item) => item.verdict === "FIXED"
  ).length;

  console.log("\n========== SUMMARY ==========");
  console.log("Tests passed:", fixed);
  console.log("Vulnerabilities found:", vulns);

  console.log(
    vulns === 0
      ? "\nALL ATTACKS BLOCKED ✔"
      : `\n${vulns} weakness(es) found.`
  );
}

main().catch((error) => {
  console.error("\nATTACK SUITE ERROR:", error);
});
