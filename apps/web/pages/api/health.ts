import type { NextApiRequest, NextApiResponse } from 'next';
import { forwardToBackend } from '../../src/lib/server/proxy';

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  await forwardToBackend(req, res, '/health');
}
