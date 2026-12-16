import type { Request, Response } from "express";

export function signIn(req: Request, res: Response): void {
  res.cookie("session", req.body.token, { secure: false, httpOnly: false } as const);
  res.cookie("session", req.body.token, { secure: false, httpOnly: true });
  res.cookie("session", req.body.token, { secure: true, httpOnly: true });
}
