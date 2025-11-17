import { Request, Response, NextFunction } from 'express';
import { JWTUtils } from '../utils/jwt';
import { sessionService } from '../services/session.service';
import { DeviceInfoExtractor } from '../utils/deviceInfo';
import { logger } from '../utils/logger';

// Extend Express Request to include user
declare global {
  namespace Express {
    interface Request {
      user?: {
        id: string;
        email: string;
        username: string;
        roles: string[];
        permissions: string[];
      };
    }
  }
}

/**
 * Authentication middleware - verifies JWT token
 */
export const authenticate = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      res.status(401).json({ error: 'No authentication token provided' });
      return;
    }

    const token = authHeader.substring(7);

    // Verify token
    const payload = JWTUtils.verifyAccessToken(token);

    // Validate session
    const deviceInfo = DeviceInfoExtractor.extract(req);
    const isValid = await sessionService.validateSession(token, deviceInfo);

    if (!isValid) {
      res.status(401).json({ error: 'Invalid or expired session' });
      return;
    }

    // Attach user to request
    req.user = {
      id: payload.sub,
      email: payload.email,
      username: payload.username,
      roles: payload.roles,
      permissions: payload.permissions,
    };

    next();
  } catch (error: any) {
    logger.error('Authentication error', { error: error.message });
    res.status(401).json({ error: 'Invalid or expired token' });
  }
};

/**
 * Optional authentication - doesn't fail if no token provided
 */
export const optionalAuthenticate = async (
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    const authHeader = req.headers.authorization;

    if (authHeader && authHeader.startsWith('Bearer ')) {
      const token = authHeader.substring(7);
      const payload = JWTUtils.verifyAccessToken(token);

      req.user = {
        id: payload.sub,
        email: payload.email,
        username: payload.username,
        roles: payload.roles,
        permissions: payload.permissions,
      };
    }
  } catch (error) {
    // Silently fail - user remains undefined
  }

  next();
};
