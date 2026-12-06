# CodeOrbit_AuthApp

Signup and login with Node.js and Express.

## How it works
- Passwords are hashed with **scrypt** and a random salt (never stored in plain text).
- Login returns a signed token (HMAC-SHA256) that expires after 1 hour. The frontend sends it as `Authorization: Bearer <token>`.
- `/api/me` is a protected route that rejects missing, tampered or expired tokens.
- Users are saved in `users.json`.

## Run
```bash
npm install
npm start          # http://localhost:3000
npm test           # signup -> login -> protected route, end to end
```
Optional: set `SECRET=some-long-random-string` so tokens stay valid across restarts.

## Endpoints
`POST /api/signup`, `POST /api/login`, `GET /api/me` (protected), `POST /api/logout`

## Manual test of the flow
1. Open http://localhost:3000, choose Create account, then register.
2. Log in with the same details: you see the welcome page (data from `/api/me`).
3. Reload: you stay logged in. Log out: you return to the form.
4. Try a wrong password or duplicate email to see the error messages.

## Notes
For a real production site use HTTPS, rate limiting and a mature library such as bcrypt or Passport.
