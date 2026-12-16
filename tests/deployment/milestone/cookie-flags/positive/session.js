const express = require("express");

const app = express();

app.post("/sign-in", (req, res) => {
  res.cookie("session", req.body.token, {
    secure: false,
    httpOnly: false,
  });
  res.send("signed in");
});
