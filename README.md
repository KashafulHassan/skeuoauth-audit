# SkeuoAuth: Authentication & Authorization Audit

A deliberately audited authentication system built with Node.js/Express,
featuring sessions and JWTs, a skeuomorphic UI (Sapphire Blue / Ocean Blue /
Neon Jade), and a self-attack suite proving the fixes.

## Features
- Session auth (httpOnly, sameSite cookies) and JWT (HS256, 15 min expiry)
- CSRF double-submit token protection
- Password strength policy (length + classes + common-word blocklist)
- Username-enumeration-resistant register/login (generic errors, constant compare)
- Role-based access control with server-assigned roles

## Setup
    npm install
    cp .env.example .env   # then edit secrets
    npm run dev            # http://localhost:3000

## Self-attack suite
    npm run attack

## Attacks covered
Broken access control, JWT tampering, CSRF, weak passwords,
username enumeration (register + login), privilege escalation, XSS token theft.

## Default admin
admin / Admin!2345 (demo only; change before real use)