const express = require("express");

const app = express();

app.post("/sign-in", (req, res) => {
  res.cookie("session", req.body.token, {
    secure: true,
    httpOnly: true,
  });
  res.send("signed in");
});
