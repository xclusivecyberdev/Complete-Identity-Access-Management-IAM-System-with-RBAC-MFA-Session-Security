import { Request, Response, NextFunction } from 'express';
import { logger } from '../utils/logger';

/**
 * Require specific permission
 */
export const requirePermission = (permission: string) => {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }

    if (!req.user.permissions.includes(permission)) {
      logger.warn('Permission denied', {
        userId: req.user.id,
        required: permission,
        has: req.user.permissions,
      });
      res.status(403).json({ error: 'Insufficient permissions' });
      return;
    }

    next();
  };
};

/**
 * Require any of the specified permissions
 */
export const requireAnyPermission = (...permissions: string[]) => {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }

    const hasPermission = permissions.some((perm) =>
      req.user!.permissions.includes(perm)
    );

    if (!hasPermission) {
      logger.warn('Permission denied', {
        userId: req.user.id,
        required: permissions,
        has: req.user.permissions,
      });
      res.status(403).json({ error: 'Insufficient permissions' });
      return;
    }

    next();
  };
};

/**
 * Require specific role
 */
export const requireRole = (role: string) => {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }

    if (!req.user.roles.includes(role)) {
      logger.warn('Role denied', {
        userId: req.user.id,
        required: role,
        has: req.user.roles,
      });
      res.status(403).json({ error: 'Insufficient permissions' });
      return;
    }

    next();
  };
};

/**
 * Require any of the specified roles
 */
export const requireAnyRole = (...roles: string[]) => {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }

    const hasRole = roles.some((role) => req.user!.roles.includes(role));

    if (!hasRole) {
      logger.warn('Role denied', {
        userId: req.user.id,
        required: roles,
        has: req.user.roles,
      });
      res.status(403).json({ error: 'Insufficient permissions' });
      return;
    }

    next();
  };
};

/**
 * Require user to be accessing their own resource or be an admin
 */
export const requireSelfOrAdmin = (userIdParam: string = 'userId') => {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }

    const targetUserId = req.params[userIdParam] || req.body[userIdParam];
    const isAdmin = req.user.roles.includes('admin') || req.user.roles.includes('super_admin');

    if (req.user.id !== targetUserId && !isAdmin) {
      logger.warn('Access denied - not self or admin', {
        userId: req.user.id,
        targetUserId,
      });
      res.status(403).json({ error: 'Access denied' });
      return;
    }

    next();
  };
};
