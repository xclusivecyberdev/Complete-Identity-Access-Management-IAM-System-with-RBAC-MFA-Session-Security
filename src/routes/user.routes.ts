import { Router } from 'express';
import { userController } from '../controllers/user.controller';
import { authenticate } from '../middleware/auth.middleware';
import { asyncHandler } from '../middleware/error.middleware';

const router = Router();

// All routes require authentication
router.use(authenticate);

router.get('/profile', asyncHandler(userController.getProfile.bind(userController)));
router.put('/profile', asyncHandler(userController.updateProfile.bind(userController)));
router.post('/change-password', asyncHandler(userController.changePassword.bind(userController)));
router.get('/login-history', asyncHandler(userController.getLoginHistory.bind(userController)));
router.get('/sessions', asyncHandler(userController.getSessions.bind(userController)));
router.delete('/sessions/:sessionId', asyncHandler(userController.revokeSession.bind(userController)));
router.delete('/sessions', asyncHandler(userController.revokeAllSessions.bind(userController)));
router.get('/statistics', asyncHandler(userController.getStatistics.bind(userController)));
router.get('/mfa-methods', asyncHandler(userController.getMFAMethods.bind(userController)));

export default router;
