import { Router } from 'express';
import authRoutes from './auth.routes';
import userRoutes from './user.routes';
import mfaRoutes from './mfa.routes';
import adminRoutes from './admin.routes';
import oauth2Routes from './oauth2.routes';

const router = Router();

// Health check
router.get('/health', (req, res) => {
  res.status(200).json({
    status: 'ok',
    timestamp: new Date().toISOString(),
    service: 'Enterprise IAM System',
  });
});

// API routes
router.use('/auth', authRoutes);
router.use('/user', userRoutes);
router.use('/mfa', mfaRoutes);
router.use('/admin', adminRoutes);
router.use('/oauth2', oauth2Routes);

export default router;
