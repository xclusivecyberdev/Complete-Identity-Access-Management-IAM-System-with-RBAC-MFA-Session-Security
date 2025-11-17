import { Router } from 'express';
import { authController } from '../controllers/auth.controller';
import { authenticate } from '../middleware/auth.middleware';
import { authRateLimiter, passwordResetRateLimiter } from '../middleware/rateLimit.middleware';
import { asyncHandler } from '../middleware/error.middleware';

const router = Router();

router.post('/register', asyncHandler(authController.register.bind(authController)));
router.post('/login', authRateLimiter, asyncHandler(authController.login.bind(authController)));
router.post('/refresh', asyncHandler(authController.refreshToken.bind(authController)));
router.post('/logout', authenticate, asyncHandler(authController.logout.bind(authController)));
router.post('/password-reset-request', passwordResetRateLimiter, asyncHandler(authController.requestPasswordReset.bind(authController)));
router.post('/password-reset', asyncHandler(authController.resetPassword.bind(authController)));
router.get('/verify-email', asyncHandler(authController.verifyEmail.bind(authController)));
router.get('/me', authenticate, asyncHandler(authController.getCurrentUser.bind(authController)));

export default router;
