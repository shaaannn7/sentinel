import http from 'node:http';
import https from 'node:https';
import type { NextApiRequest, NextApiResponse } from 'next';

export function getBackendBaseUrl(): string {
  return (
    process.env.BACKEND_INTERNAL_URL ||
    process.env.NEXT_PUBLIC_API_URL ||
    'http://127.0.0.1:8000'
  ).replace(/\/$/, '');
}

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'host',
]);

export function forwardToBackend(
  req: NextApiRequest,
  res: NextApiResponse,
  targetPath: string,
): Promise<void> {
  return new Promise((resolve) => {
    const base = getBackendBaseUrl();
    const targetUrl = new URL(`${base}${targetPath}`);
    const client = targetUrl.protocol === 'https:' ? https : http;

    const outgoingHeaders: Record<string, string | string[]> = {};
    for (const [k, v] of Object.entries(req.headers)) {
      if (!v || HOP_BY_HOP_HEADERS.has(k.toLowerCase())) continue;
      outgoingHeaders[k] = v;
    }

    const remoteAddr = req.socket?.remoteAddress || '';
    if (remoteAddr) {
      const prevForwarded = outgoingHeaders['x-forwarded-for'];
      const prevStr = Array.isArray(prevForwarded) ? prevForwarded.join(', ') : prevForwarded || '';
      outgoingHeaders['x-forwarded-for'] = prevStr ? `${prevStr}, ${remoteAddr}` : remoteAddr;
      if (!outgoingHeaders['x-real-ip']) {
        outgoingHeaders['x-real-ip'] = remoteAddr;
      }
    }

    const proxyReq = client.request(
      targetUrl,
      {
        method: req.method || 'GET',
        headers: outgoingHeaders,
      },
      (proxyRes) => {
        for (const [k, v] of Object.entries(proxyRes.headers)) {
          if (v !== undefined && !HOP_BY_HOP_HEADERS.has(k.toLowerCase())) {
            res.setHeader(k, v);
          }
        }
        res.statusCode = proxyRes.statusCode || 502;
        proxyRes.pipe(res);
        proxyRes.on('end', () => resolve());
      },
    );

    proxyReq.on('error', (err) => {
      if (!res.headersSent) {
        res.status(502).json({
          error: `Backend proxy error: ${err.message}`,
          code: 'BAD_GATEWAY',
          request_id: String(req.headers['x-request-id'] || ''),
        });
      }
      resolve();
    });

    req.pipe(proxyReq);
  });
}
