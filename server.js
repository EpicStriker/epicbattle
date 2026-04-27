const express = require("express");
const fs = require("fs");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcrypt");

const app = express();
app.use(express.json());

const SECRET = "epicbattle_secret_key";

const USERS_DB = "./users.json";
const POSTS_DB = "./posts.json";

/* =====================
   INIT FILES
===================== */
function load(file){
if(!fs.existsSync(file)) fs.writeFileSync(file,"[]");
return JSON.parse(fs.readFileSync(file));
}

function save(file,data){
fs.writeFileSync(file, JSON.stringify(data,null,2));
}

/* =====================
   REGISTER USER (staff create)
===================== */
app.post("/api/register", async (req,res)=>{
const {user,pass,role} = req.body;

let users = load(USERS_DB);

const hash = await bcrypt.hash(pass,10);

users.push({
user,
pass:hash,
role: role || "helper"
});

save(USERS_DB,users);

res.json({ok:true});
});

/* =====================
   LOGIN (JWT)
===================== */
app.post("/api/login", async (req,res)=>{
const {user,pass} = req.body;

let users = load(USERS_DB);

let u = users.find(x=>x.user===user);
if(!u) return res.status(401).json({error:"no user"});

let ok = await bcrypt.compare(pass,u.pass);
if(!ok) return res.status(401).json({error:"wrong pass"});

let token = jwt.sign({
user:u.user,
role:u.role
}, SECRET);

res.json({token});
});

/* =====================
   AUTH MIDDLEWARE
===================== */
function auth(req,res,next){
let token = req.headers.authorization;

if(!token) return res.status(401).json({error:"no token"});

try{
let data = jwt.verify(token,SECRET);
req.user = data;
next();
}catch{
res.status(401).json({error:"invalid token"});
}
}

/* =====================
   ROLE CHECK
===================== */
function adminOnly(req,res,next){
if(req.user.role !== "admin"){
return res.status(403).json({error:"no permission"});
}
next();
}

/* =====================
   CREATE POST (ADMIN ONLY)
===================== */
app.post("/api/post",auth,adminOnly,(req,res)=>{
let posts = load(POSTS_DB);

posts.unshift({
title:req.body.title,
text:req.body.text,
author:req.user.user,
time:Date.now()
});

save(POSTS_DB,posts);

res.json({ok:true});
});

/* =====================
   GET POSTS (ALL)
===================== */
app.get("/api/posts",(req,res)=>{
res.json(load(POSTS_DB));
});

/* =====================
   START
===================== */
app.listen(3000,()=>{
console.log("Staff system PRO running");
});