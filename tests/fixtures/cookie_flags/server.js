const express = require("express");

const app = express();
const PLAIN_HTTP = false;

app.get("/flagged", (req, res) => {
  res.cookie("session", req.query.token, { secure: false });
  res.cookie("session", req.query.token, { httpOnly: false });
  const defaults = { sameSite: "lax" };
  res.cookie("session", req.query.token, {
    secure: false,
    httpOnly: false,
  });
  res.cookie("session", req.query.token, { "secure": false });
  res.cookie("session", req.query.token, { ...defaults, secure: PLAIN_HTTP });
  res.send("ok");
});

app.get("/controls", (req, res) => {
  const isProduction = process.env.NODE_ENV === "production";
  const options = { secure: false, httpOnly: false };
  res.cookie("session", req.query.token, { secure: true, httpOnly: true });
  res.cookie("session", req.query.token);
  res.cookie("session", req.query.token, { secure: req.secure, httpOnly: isProduction });
  res.cookie("session", req.query.token, { sameSite: "none", secure: true });
  res.cookie("session", req.query.token, { httponly: false });
  res.cookie("session", { secure: false });
  res.clearCookie("session", { secure: false, httpOnly: false });
  Cookies.set("session", req.query.token, { secure: false });
  res.cookie("session", req.query.token, options);
  res.cookie("session", req.query.token, { secure: process.env.NODE_ENV === "production" ? true : false });
  res.cookie("session", req.query.token, { secure: !false });
  res.cookie("session", req.query.token, { httpOnly: req.query.x ?? false });
  res.send("ok");
});
