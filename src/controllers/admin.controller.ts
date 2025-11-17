import { Request, Response } from 'express';
import { userService } from '../services/user.service';
import { rbacService } from '../services/rbac.service';
import { oauth2Service } from '../services/oauth2.service';
import { auditService } from '../services/audit.service';
import { logger } from '../utils/logger';

export class AdminController {
  // User Management
  async getAllUsers(req: Request, res: Response): Promise<void> {
    try {
      const filters = {
        is_active: req.query.is_active === 'true' ? true : req.query.is_active === 'false' ? false : undefined,
        is_email_verified: req.query.is_email_verified === 'true' ? true : req.query.is_email_verified === 'false' ? false : undefined,
        search: req.query.search as string,
        limit: parseInt(req.query.limit as string) || 50,
        offset: parseInt(req.query.offset as string) || 0,
      };

      const result = await userService.getAllUsers(filters);
      res.status(200).json(result);
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }

  async activateUser(req: Request, res: Response): Promise<void> {
    try {
      const { userId } = req.params;
      await userService.activateUser(userId, req.user!.id);
      res.status(200).json({ message: 'User activated successfully' });
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  async deactivateUser(req: Request, res: Response): Promise<void> {
    try {
      const { userId } = req.params;
      await userService.deactivateUser(userId, req.user!.id);
      res.status(200).json({ message: 'User deactivated successfully' });
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  async lockUser(req: Request, res: Response): Promise<void> {
    try {
      const { userId } = req.params;
      const duration = parseInt(req.body.duration) || 30;
      await userService.lockUser(userId, req.user!.id, duration);
      res.status(200).json({ message: 'User locked successfully' });
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  async unlockUser(req: Request, res: Response): Promise<void> {
    try {
      const { userId } = req.params;
      await userService.unlockUser(userId, req.user!.id);
      res.status(200).json({ message: 'User unlocked successfully' });
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  async deleteUser(req: Request, res: Response): Promise<void> {
    try {
      const { userId } = req.params;
      await userService.deleteUser(userId, req.user!.id);
      res.status(200).json({ message: 'User deleted successfully' });
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  // Role Management
  async getRoles(req: Request, res: Response): Promise<void> {
    try {
      const roles = await rbacService.getRoles();
      res.status(200).json({ roles });
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }

  async createRole(req: Request, res: Response): Promise<void> {
    try {
      const { name, description, permission_ids } = req.body;
      const role = await rbacService.createRole(name, description, permission_ids, req.user!.id);
      res.status(201).json({ role });
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  async updateRole(req: Request, res: Response): Promise<void> {
    try {
      const { roleId } = req.params;
      const { name, description, permission_ids } = req.body;
      const role = await rbacService.updateRole(roleId, name, description, permission_ids, req.user!.id);
      res.status(200).json({ role });
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  async deleteRole(req: Request, res: Response): Promise<void> {
    try {
      const { roleId } = req.params;
      await rbacService.deleteRole(roleId, req.user!.id);
      res.status(200).json({ message: 'Role deleted successfully' });
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  async assignRole(req: Request, res: Response): Promise<void> {
    try {
      const { userId, roleId, expires_at } = req.body;
      await rbacService.assignRoleToUser(userId, roleId, req.user!.id, expires_at);
      res.status(200).json({ message: 'Role assigned successfully' });
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  async removeRole(req: Request, res: Response): Promise<void> {
    try {
      const { userId, roleId } = req.params;
      await rbacService.removeRoleFromUser(userId, roleId, req.user!.id);
      res.status(200).json({ message: 'Role removed successfully' });
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  // Audit & Security
  async getAuditLogs(req: Request, res: Response): Promise<void> {
    try {
      const filters = {
        user_id: req.query.user_id as string,
        action: req.query.action as string,
        status: req.query.status as string,
        limit: parseInt(req.query.limit as string) || 50,
        offset: parseInt(req.query.offset as string) || 0,
      };

      const result = await auditService.getLogs(filters);
      res.status(200).json(result);
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }

  async getSecurityEvents(req: Request, res: Response): Promise<void> {
    try {
      const filters = {
        user_id: req.query.user_id as string,
        severity: req.query.severity as string,
        resolved: req.query.resolved === 'true' ? true : req.query.resolved === 'false' ? false : undefined,
        limit: parseInt(req.query.limit as string) || 50,
        offset: parseInt(req.query.offset as string) || 0,
      };

      const result = await auditService.getSecurityEvents(filters);
      res.status(200).json(result);
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }

  async getDashboardMetrics(req: Request, res: Response): Promise<void> {
    try {
      const days = parseInt(req.query.days as string) || 7;
      const metrics = await auditService.getDashboardMetrics(days);
      res.status(200).json({ metrics });
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }

  // OAuth2 Management
  async getOAuth2Clients(req: Request, res: Response): Promise<void> {
    try {
      const clients = await oauth2Service.getAllClients();
      res.status(200).json({ clients });
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }
}

export const adminController = new AdminController();
