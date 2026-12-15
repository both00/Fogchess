# FogChess

A responsive chess community website with account registration/login, profiles, friend requests, private friend chat, emoji picker, and real-time casual chess matches.

## Included
- Email + username registration and login (passwords hashed with bcrypt).
- PostgreSQL-backed users, friend relationships, chat history and session storage.
- Search players, send/accept friend requests, remove friends through the API.
- Live friend challenges and legal chess moves validated by `chess.js` on the server.
- Solo games against a built-in chess bot with Easy, Medium and Hard search settings. Bot games run in the browser and do not change ratings or require another account.
- Resign and quit controls, move history, board flip and promotion (queen default).
- Profile display name, avatar symbol, six background choices, and password-confirmed account deletion.
- Responsive dark monochrome interface.

## Deploy with GitHub + Render + Neon
1. Create a PostgreSQL project in Neon. Copy its pooled connection string and keep `?sslmode=require`.
2. Create a GitHub repository named `fogChess` and upload the contents of this folder (the `public` folder must be at the project root).
3. In Render, create **New + → Web Service**, connect the repository, and use:
   - Build command: `npm install`
   - Start command: `npm start`
4. Add environment variables in Render:
   - `DATABASE_URL` = Neon connection string
   - `SESSION_SECRET` = a long random secret (at least 32 characters)
   - `NODE_ENV` = `production`
5. Deploy. On startup, FogChess creates the required PostgreSQL tables automatically.
6. Open the Render URL and create an account. To play solo, choose **Play against a bot** on the Play chess page. To play a friend, create two accounts in separate browsers/devices, add each other as friends, then send a chess request.

## Run locally (optional)
- Install Node.js 20 or newer.
- Copy `.env.example` to `.env`, set `DATABASE_URL` and `SESSION_SECRET`.
- Run `npm install`, then `npm start`; open `http://localhost:3000`.

## Important notes
- This project requires a persistent PostgreSQL database. Render's ephemeral filesystem is not used for user data.
- A free hosting plan may sleep when idle; it cannot guarantee 24/7 availability. Use a suitable always-on plan if you need continuous uptime.
- This is a casual friend-play release, not a rated competitive platform. Ranked matchmaking, clocks, tournaments, password reset/email verification, moderation tools and anti-cheat are not included.
- Keep `.env` private. Never upload it to GitHub.
