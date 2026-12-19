import type { Request, Response } from 'express';
export function handler(req: Request & { login: (u: unknown, cb: (e?: Error) => void) => void }, res: Response) {
  req.login({ id: 1 }, (err) => (err ? res.status(500).end() : res.redirect('/')));
}
