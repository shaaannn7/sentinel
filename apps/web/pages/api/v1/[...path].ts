import type { NextApiRequest, NextApiResponse } from 'next';
import { forwardToBackend } from '../../../src/lib/server/proxy';

export const config = {
  api: {
    bodyParser: false,
    responseLimit: false,
  },
};

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const urlPath = req.url || '/api/v1';
  await forwardToBackend(req, res, urlPath);
}
