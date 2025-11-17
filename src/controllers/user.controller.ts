import { Request, Response } from 'express';
import { userService } from '../services/user.service';
import { sessionService } from '../services/session.service';
import { mfaService } from '../services/mfa.service';
import { Validators } from '../utils/validators';
import { logger } from '../utils/logger';

export class UserController {
  async getProfile(req: Request, res: Response): Promise<void> {
    try {
      const user = await userService.getUserById(req.user!.id);
      if (!user) {
        res.status(404).json({ error: 'User not found' });
        return;
      }
      const { password_hash, ...sanitizedUser } = user;
      res.status(200).json({ user: sanitizedUser });
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }

  async updateProfile(req: Request, res: Response): Promise<void> {
    try {
      const data = Validators.validate(Validators.updateProfileSchema, req.body);
      const user = await userService.updateProfile(req.user!.id, data);
      const { password_hash, ...sanitizedUser } = user;
      res.status(200).json({ user: sanitizedUser });
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  async changePassword(req: Request, res: Response): Promise<void> {
    try {
      const data = Validators.validate(Validators.changePasswordSchema, req.body);
      await userService.changePassword(req.user!.id, data.current_password, data.new_password);
      res.status(200).json({ message: 'Password changed successfully' });
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  async getLoginHistory(req: Request, res: Response): Promise<void> {
    try {
      const limit = parseInt(req.query.limit as string) || 50;
      const history = await userService.getLoginHistory(req.user!.id, limit);
      res.status(200).json({ history });
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }

  async getSessions(req: Request, res: Response): Promise<void> {
    try {
      const sessions = await sessionService.getUserSessions(req.user!.id);
      res.status(200).json({ sessions });
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }

  async revokeSession(req: Request, res: Response): Promise<void> {
    try {
      const { sessionId } = req.params;
      await sessionService.revokeSession(sessionId, req.user!.id);
      res.status(200).json({ message: 'Session revoked successfully' });
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  async revokeAllSessions(req: Request, res: Response): Promise<void> {
    try {
      await sessionService.revokeAllUserSessions(req.user!.id);
      res.status(200).json({ message: 'All sessions revoked successfully' });
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }

  async getStatistics(req: Request, res: Response): Promise<void> {
    try {
      const stats = await userService.getUserStatistics(req.user!.id);
      res.status(200).json({ statistics: stats });
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }

  async getMFAMethods(req: Request, res: Response): Promise<void> {
    try {
      const methods = await mfaService.getUserMFAMethods(req.user!.id);
      res.status(200).json({ methods });
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }
}

export const userController = new UserController();
