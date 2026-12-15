require("dotenv").config();
const express = require("express");
const http = require("http");
const path = require("path");
const helmet = require("helmet");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const rateLimit = require("express-rate-limit");
const { Server } = require("socket.io");
const { Chess } = require("chess.js");

const app = express();
const server = http.createServer(app);
const io = new Server(server);
const PORT = process.env.PORT || 3000;
if (!process.env.DATABASE_URL) {
  console.error("DATABASE_URL is required. Copy .env.example to .env and configure PostgreSQL.");
  process.exit(1);
}
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error("SESSION_SECRET must be set to a random string of at least 32 characters.");
  process.exit(1);
}
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : undefined
});

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      username VARCHAR(24) UNIQUE NOT NULL,
      display_name VARCHAR(40) NOT NULL,
      email VARCHAR(254) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      avatar VARCHAR(8) NOT NULL DEFAULT '♟',
      background VARCHAR(24) NOT NULL DEFAULT 'slate',
      level INTEGER NOT NULL DEFAULT 1,
      xp INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS friendships (
      id BIGSERIAL PRIMARY KEY,
      requester BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      addressee BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      status VARCHAR(12) NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(requester, addressee),
      CHECK(requester <> addressee)
    );
    CREATE TABLE IF NOT EXISTS games (
      id UUID PRIMARY KEY,
      white_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
      black_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
      fen TEXT NOT NULL,
      pgn TEXT NOT NULL DEFAULT '',
      status VARCHAR(16) NOT NULL DEFAULT 'active',
      result TEXT,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS messages (
      id BIGSERIAL PRIMARY KEY,
      sender_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      receiver_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      body VARCHAR(500) NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS messages_pair_idx ON messages(sender_id, receiver_id, created_at);
    CREATE INDEX IF NOT EXISTS friendships_users_idx ON friendships(requester, addressee, status);
  `);
}
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "32kb" }));
app.use(session({
  store: new PgSession({ pool, tableName: "user_sessions", createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 24 * 14
  }
}));
app.use(express.static(path.join(__dirname, "public")));
const authLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false });
const messageLimit = rateLimit({ windowMs: 60 * 1000, limit: 40, standardHeaders: true, legacyHeaders: false });
const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);
const requireAuth = (req,res,next) => req.session.userId ? next() : res.status(401).json({ error: "Please log in first." });
const publicUser = row => ({
  id: row.id, username: row.username, displayName: row.display_name,
  avatar: row.avatar, background: row.background, level: row.level, xp: row.xp
});
async function areFriends(a,b) {
  const r = await pool.query(
    "SELECT 1 FROM friendships WHERE status='accepted' AND ((requester=$1 AND addressee=$2) OR (requester=$2 AND addressee=$1))",
    [a,b]
  );
  return r.rowCount > 0;
}
function cleanText(v,max) { return String(v || "").trim().slice(0,max); }

app.post("/api/register", authLimit, asyncRoute(async (req,res) => {
  const username = cleanText(req.body.username,24).toLowerCase();
  const displayName = cleanText(req.body.displayName || req.body.username,40);
  const email = cleanText(req.body.email,254).toLowerCase();
  const password = String(req.body.password || "");
  if (!/^[a-z0-9_]{3,24}$/.test(username)) return res.status(400).json({error:"Username must be 3–24 letters, numbers or underscores."});
  if (!displayName || displayName.length > 40) return res.status(400).json({error:"Display name must be 1–40 characters."});
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({error:"Enter a valid email address."});
  if (password.length < 8 || password.length > 72) return res.status(400).json({error:"Password must be 8–72 characters."});
  const hash = await bcrypt.hash(password,12);
  try {
    const r = await pool.query(
      "INSERT INTO users(username,display_name,email,password_hash) VALUES($1,$2,$3,$4) RETURNING *",
      [username,displayName,email,hash]
    );
    req.session.userId = r.rows[0].id;
    res.json({user:publicUser(r.rows[0])});
  } catch(e) {
    if (e.code === "23505") return res.status(409).json({error:"That username or email is already registered."});
    throw e;
  }
}));
app.post("/api/login", authLimit, asyncRoute(async (req,res) => {
  const login = cleanText(req.body.login,254).toLowerCase();
  const r = await pool.query("SELECT * FROM users WHERE username=$1 OR email=$1",[login]);
  if (!r.rowCount || !(await bcrypt.compare(String(req.body.password || ""),r.rows[0].password_hash)))
    return res.status(401).json({error:"Incorrect username/email or password."});
  req.session.userId = r.rows[0].id;
  res.json({user:publicUser(r.rows[0])});
}));
app.post("/api/logout", requireAuth, (req,res) => req.session.destroy(() => {
  res.clearCookie("connect.sid"); res.json({ok:true});
}));
app.get("/api/me", requireAuth, asyncRoute(async (req,res) => {
  const r = await pool.query("SELECT * FROM users WHERE id=$1",[req.session.userId]);
  if (!r.rowCount) return req.session.destroy(() => res.status(401).json({error:"Account not found."}));
  res.json({user:publicUser(r.rows[0])});
}));
app.patch("/api/profile", requireAuth, asyncRoute(async (req,res) => {
  const displayName = cleanText(req.body.displayName,40);
  const avatar = cleanText(req.body.avatar,8);
  const background = cleanText(req.body.background,24);
  const allowedBg = ["slate","midnight","fog","forest","violet","sand"];
  const allowedAvatars = ["♟","♞","♜","♛","♚","♝","🐺","🦊","🐼","🐱","🐸","👑"];
  if (!displayName) return res.status(400).json({error:"Display name cannot be empty."});
  if (!allowedBg.includes(background) || !allowedAvatars.includes(avatar)) return res.status(400).json({error:"Invalid profile option."});
  const r = await pool.query("UPDATE users SET display_name=$1,avatar=$2,background=$3 WHERE id=$4 RETURNING *",
    [displayName,avatar,background,req.session.userId]);
  res.json({user:publicUser(r.rows[0])});
}));
app.delete("/api/account", requireAuth, asyncRoute(async (req,res) => {
  if (!await bcrypt.compare(String(req.body.password || ""), (await pool.query("SELECT password_hash FROM users WHERE id=$1",[req.session.userId])).rows[0]?.password_hash || "$2a$12$invalid")) {
    return res.status(403).json({error:"Password confirmation failed."});
  }
  const id=req.session.userId;
  await pool.query("DELETE FROM users WHERE id=$1",[id]);
  req.session.destroy(()=>{res.clearCookie("connect.sid");res.json({ok:true});});
}));
app.get("/api/friends", requireAuth, asyncRoute(async (req,res) => {
  const id=req.session.userId;
  const [friends,incoming,outgoing] = await Promise.all([
    pool.query(`SELECT u.id,u.username,u.display_name,u.avatar,u.background,u.level,u.xp FROM friendships f JOIN users u ON u.id=CASE WHEN f.requester=$1 THEN f.addressee ELSE f.requester END WHERE f.status='accepted' AND (f.requester=$1 OR f.addressee=$1) ORDER BY u.display_name`,[id]),
    pool.query("SELECT f.id,u.id AS user_id,u.username,u.display_name,u.avatar,u.level FROM friendships f JOIN users u ON u.id=f.requester WHERE f.addressee=$1 AND f.status='pending' ORDER BY f.created_at DESC",[id]),
    pool.query("SELECT f.id,u.id AS user_id,u.username,u.display_name,u.avatar,u.level FROM friendships f JOIN users u ON u.id=f.addressee WHERE f.requester=$1 AND f.status='pending' ORDER BY f.created_at DESC",[id])
  ]);
  res.json({friends:friends.rows.map(publicUser),incoming:incoming.rows,outgoing:outgoing.rows});
}));
app.get("/api/users/search", requireAuth, asyncRoute(async (req,res) => {
  const q=cleanText(req.query.q,30);
  if(q.length<2)return res.json({users:[]});
  const r=await pool.query("SELECT id,username,display_name,avatar,background,level,xp FROM users WHERE id<>$1 AND (username ILIKE $2 OR display_name ILIKE $2) ORDER BY display_name LIMIT 15",[req.session.userId,`%${q}%`]);
  res.json({users:r.rows.map(publicUser)});
}));
app.post("/api/friends/request", requireAuth, asyncRoute(async (req,res) => {
  const target=Number(req.body.userId);
  if(!Number.isSafeInteger(target)||target===Number(req.session.userId))return res.status(400).json({error:"Choose another player."});
  const exists=await pool.query("SELECT id FROM users WHERE id=$1",[target]);
  if(!exists.rowCount)return res.status(404).json({error:"Player not found."});
  try { await pool.query("INSERT INTO friendships(requester,addressee) VALUES($1,$2)",[req.session.userId,target]); }
  catch(e){if(e.code==="23505")return res.status(409).json({error:"A request already exists. Check your friend requests."});throw e;}
  io.to(`user:${target}`).emit("friend-update");
  res.json({ok:true});
}));
app.post("/api/friends/respond", requireAuth, asyncRoute(async (req,res) => {
  const id=Number(req.body.requestId), action=req.body.action;
  if(!["accept","decline"].includes(action))return res.status(400).json({error:"Invalid response."});
  const r=await pool.query("UPDATE friendships SET status=$1 WHERE id=$2 AND addressee=$3 AND status='pending' RETURNING requester",
    [action==="accept"?"accepted":"declined",id,req.session.userId]);
  if(!r.rowCount)return res.status(404).json({error:"Request not found."});
  io.to(`user:${r.rows[0].requester}`).emit("friend-update");
  res.json({ok:true});
}));
app.delete("/api/friends/:id", requireAuth, asyncRoute(async (req,res) => {
  const other=Number(req.params.id);
  await pool.query("DELETE FROM friendships WHERE (requester=$1 AND addressee=$2) OR (requester=$2 AND addressee=$1)",[req.session.userId,other]);
  res.json({ok:true});
}));
app.get("/api/messages/:friendId", requireAuth, asyncRoute(async (req,res) => {
  const friend=Number(req.params.friendId);
  if(!await areFriends(req.session.userId,friend))return res.status(403).json({error:"You can only chat with friends."});
  const r=await pool.query(`SELECT m.id,m.sender_id,m.receiver_id,m.body,m.created_at,u.display_name,u.avatar
    FROM messages m JOIN users u ON u.id=m.sender_id
    WHERE (sender_id=$1 AND receiver_id=$2) OR (sender_id=$2 AND receiver_id=$1)
    ORDER BY m.created_at DESC LIMIT 100`,[req.session.userId,friend]);
  res.json({messages:r.rows.reverse()});
}));
app.post("/api/messages", requireAuth, messageLimit, asyncRoute(async (req,res) => {
  const receiver=Number(req.body.receiverId), body=cleanText(req.body.body,500);
  if(!body)return res.status(400).json({error:"Message cannot be empty."});
  if(!await areFriends(req.session.userId,receiver))return res.status(403).json({error:"You can only message friends."});
  const r=await pool.query("INSERT INTO messages(sender_id,receiver_id,body) VALUES($1,$2,$3) RETURNING *",[req.session.userId,receiver,body]);
  const sender=await pool.query("SELECT display_name,avatar FROM users WHERE id=$1",[req.session.userId]);
  const msg={...r.rows[0],display_name:sender.rows[0].display_name,avatar:sender.rows[0].avatar};
  io.to(`user:${receiver}`).emit("new-message",msg);
  res.json({message:msg});
}));
app.post("/api/games/invite", requireAuth, asyncRoute(async (req,res) => {
  const target=Number(req.body.userId);
  if(!await areFriends(req.session.userId,target))return res.status(403).json({error:"You can only challenge a friend."});
  const sender=await pool.query("SELECT id,username,display_name,avatar,level FROM users WHERE id=$1",[req.session.userId]);
  const clockSeconds=Math.min(10800,Math.max(60,Number(req.body.clockSeconds)||300));
  io.to(`user:${target}`).emit("game-invite",{from:publicUser(sender.rows[0]),clockSeconds});
  res.json({ok:true});
}));
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:"Server error. Please try again."});});
io.use(async (socket,next)=>{
  const cookie=socket.handshake.headers.cookie||"";
  const sid=(cookie.match(/connect\.sid=s%3A([^;]+)/)||cookie.match(/connect\.sid=s:([^;]+)/)||[])[1];
  if(!sid)return next(new Error("Unauthorized"));
  const signature=require("cookie-signature");
  let id;try{id=signature.unsign(decodeURIComponent(sid),process.env.SESSION_SECRET);}catch{}
  if(!id)return next(new Error("Unauthorized"));
  const result=await pool.query("SELECT sess FROM user_sessions WHERE sid=$1 AND expire>NOW()",[id]).catch(()=>({rows:[]}));
  const sessionData=result.rows[0]?.sess;
  if(!sessionData?.userId)return next(new Error("Unauthorized"));
  socket.userId=String(sessionData.userId);next();
});
io.on("connection",socket=>socket.join(`user:${socket.userId}`));

const gameRooms = new Map();
const gamesByUser = new Map();
io.on("connection",socket=>{
  socket.on("game:accept",async ({opponentId,clockSeconds}={})=>{
    const opponent=String(opponentId||"");
    if(!/^\d+$/.test(opponent)||opponent===socket.userId||!await areFriends(socket.userId,opponent))return;
    const room=require("crypto").randomUUID();
    const white=socket.userId,black=opponent;
    const seconds=Math.min(10800,Math.max(60,Number(clockSeconds)||300));
    const game={id:room,white,black,chess:new Chess(),status:"active",clockSeconds:seconds};
    gameRooms.set(room,game);gamesByUser.set(white,room);gamesByUser.set(black,room);
    io.to(`user:${white}`).emit("game-start",{id:room,color:"w",fen:game.chess.fen(),clockSeconds:seconds});
    io.to(`user:${black}`).emit("game-start",{id:room,color:"b",fen:game.chess.fen(),clockSeconds:seconds});
  });
  socket.on("game:move",({gameId,from,to,promotion}={})=>{
    const game=gameRooms.get(gameId);if(!game||game.status!=="active")return;
    const color=socket.userId===game.white?"w":socket.userId===game.black?"b":null;
    if(!color||game.chess.turn()!==color)return;
    let move;try{move=game.chess.move({from,to,promotion:promotion||"q"});}catch{return;}
    if(!move)return;
    const finished=game.chess.isGameOver();
    if(finished)game.status="finished";
    const payload={fen:game.chess.fen(),pgn:game.chess.pgn(),move,finished,result:game.chess.isCheckmate()?(color==="w"?"White wins by checkmate":"Black wins by checkmate"):game.chess.isDraw()?"Draw":null};
    io.to(`user:${game.white}`).emit("game:update",payload);
    io.to(`user:${game.black}`).emit("game:update",payload);
    if(finished){gamesByUser.delete(game.white);gamesByUser.delete(game.black);}
  });
  socket.on("game:resign",({gameId}={})=>{
    const game=gameRooms.get(gameId);if(!game||game.status!=="active")return;
    const color=socket.userId===game.white?"w":socket.userId===game.black?"b":null;if(!color)return;
    game.status="finished";const result=color==="w"?"Black wins by resignation":"White wins by resignation";
    const payload={finished:true,result,fen:game.chess.fen()};
    io.to(`user:${game.white}`).emit("game:update",payload);io.to(`user:${game.black}`).emit("game:update",payload);
    gamesByUser.delete(game.white);gamesByUser.delete(game.black);
  });
  socket.on("game:quit",({gameId}={})=>{
    const game=gameRooms.get(gameId);if(!game)return;
    const color=socket.userId===game.white?"w":socket.userId===game.black?"b":null;if(!color)return;
    game.status="finished";const payload={finished:true,result:"Game ended when a player left.",fen:game.chess.fen()};
    io.to(`user:${game.white}`).emit("game:update",payload);io.to(`user:${game.black}`).emit("game:update",payload);
    gamesByUser.delete(game.white);gamesByUser.delete(game.black);gameRooms.delete(gameId);
  });
});
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
initDb().then(()=>server.listen(PORT,()=>console.log(`FogChess running on port ${PORT}`)))
  .catch(e=>{console.error("Database initialization failed:",e);process.exit(1);});
