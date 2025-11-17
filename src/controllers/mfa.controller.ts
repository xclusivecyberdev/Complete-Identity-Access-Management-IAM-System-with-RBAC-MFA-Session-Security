import { Request, Response } from 'express';
import { mfaService } from '../services/mfa.service';
import { Validators } from '../utils/validators';
import { logger } from '../utils/logger';

export class MFAController {
  async setupTOTP(req: Request, res: Response): Promise<void> {
    try {
      const result = await mfaService.setupTOTP(req.user!.id);
      res.status(200).json({
        secret: result.secret,
        qrCode: result.qrCode,
        backupCodes: result.backupCodes,
      });
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }

  async verifyTOTP(req: Request, res: Response): Promise<void> {
    try {
      const data = Validators.validate(Validators.verifyTOTPSchema, req.body);
      const isValid = await mfaService.verifyAndEnableTOTP(req.user!.id, data.token);

      if (isValid) {
        res.status(200).json({ message: 'TOTP enabled successfully' });
      } else {
        res.status(400).json({ error: 'Invalid TOTP token' });
      }
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  async setupSMS(req: Request, res: Response): Promise<void> {
    try {
      const data = Validators.validate(Validators.setupSMSSchema, req.body);
      await mfaService.setupSMS(req.user!.id, data.phone_number);
      res.status(200).json({ message: 'SMS verification code sent' });
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  async verifySMS(req: Request, res: Response): Promise<void> {
    try {
      const data = Validators.validate(Validators.verifyCodeSchema, req.body);
      const isValid = await mfaService.verifyAndEnableSMS(req.user!.id, data.code);

      if (isValid) {
        res.status(200).json({ message: 'SMS MFA enabled successfully' });
      } else {
        res.status(400).json({ error: 'Invalid verification code' });
      }
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  async disableMFA(req: Request, res: Response): Promise<void> {
    try {
      const { method } = req.params;
      await mfaService.disableMFAMethod(req.user!.id, method as any);
      res.status(200).json({ message: 'MFA method disabled successfully' });
    } catch (error: any) {
      res.status(400).json({ error: error.message });
    }
  }

  async regenerateBackupCodes(req: Request, res: Response): Promise<void> {
    try {
      const codes = await mfaService.regenerateBackupCodes(req.user!.id);
      res.status(200).json({ backupCodes: codes });
    } catch (error: any) {
      res.status(500).json({ error: error.message });
    }
  }
}

export const mfaController = new MFAController();
