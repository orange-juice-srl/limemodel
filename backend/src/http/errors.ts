import type { ErrorRequestHandler, RequestHandler } from "express";

export class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message?: string,
  ) {
    super(message ?? code);
  }
}

export const notFound: RequestHandler = (_req, res) => {
  res.status(404).json({ error: "not_found" });
};

/** Never echoes request bodies or internal messages back to the client or the log. */
export const errorHandler: ErrorRequestHandler = (err, req, res, _next) => {
  if (err instanceof HttpError) {
    res.status(err.status).json({ error: err.code, message: err.message, requestId: req.requestId });
    return;
  }
  const e = err as { type?: string; status?: number };
  if (e?.type === "entity.too.large") {
    res.status(413).json({ error: "payload_too_large", requestId: req.requestId });
    return;
  }
  if (e?.type === "entity.parse.failed") {
    res.status(400).json({ error: "invalid_json", requestId: req.requestId });
    return;
  }
  console.error(
    JSON.stringify({ level: "error", msg: "unhandled_error", requestId: req.requestId, name: (err as Error)?.name }),
  );
  res.status(500).json({ error: "internal_error", requestId: req.requestId });
};
