import { Router } from 'express';
import { mfaController } from '../controllers/mfa.controller';
import { authenticate } from '../middleware/auth.middleware';
import { asyncHandler } from '../middleware/error.middleware';

const router = Router();

// All routes require authentication
router.use(authenticate);

router.post('/totp/setup', asyncHandler(mfaController.setupTOTP.bind(mfaController)));
router.post('/totp/verify', asyncHandler(mfaController.verifyTOTP.bind(mfaController)));
router.post('/sms/setup', asyncHandler(mfaController.setupSMS.bind(mfaController)));
router.post('/sms/verify', asyncHandler(mfaController.verifySMS.bind(mfaController)));
router.delete('/:method', asyncHandler(mfaController.disableMFA.bind(mfaController)));
router.post('/backup-codes/regenerate', asyncHandler(mfaController.regenerateBackupCodes.bind(mfaController)));

export default router;
