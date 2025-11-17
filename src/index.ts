import express, { Express } from 'express';
import helmet from 'helmet';
import cors from 'cors';
import morgan from 'morgan';
import { config } from './config';
import { db } from './config/database';
import { redis } from './config/redis';
import { logger, httpLogStream } from './utils/logger';
import routes from './routes';
import { errorHandler, notFoundHandler } from './middleware/error.middleware';
import { apiRateLimiter } from './middleware/rateLimit.middleware';

class Server {
  private app: Express;

  constructor() {
    this.app = express();
    this.setupMiddleware();
    this.setupRoutes();
    this.setupErrorHandling();
  }

  private setupMiddleware(): void {
    // Security middleware
    this.app.use(helmet());

    // CORS
    this.app.use(
      cors({
        origin: config.app.frontendUrl,
        credentials: true,
      })
    );

    // Body parsing
    this.app.use(express.json());
    this.app.use(express.urlencoded({ extended: true }));

    // Logging
    this.app.use(morgan('combined', { stream: httpLogStream }));

    // Rate limiting
    this.app.use('/api', apiRateLimiter);

    // Trust proxy (for accurate IP detection behind reverse proxy)
    this.app.set('trust proxy', true);
  }

  private setupRoutes(): void {
    // API routes
    this.app.use('/api/v1', routes);

    // Root endpoint
    this.app.get('/', (req, res) => {
      res.json({
        name: config.app.name,
        version: '1.0.0',
        status: 'running',
        documentation: '/api/v1/docs',
      });
    });
  }

  private setupErrorHandling(): void {
    // 404 handler
    this.app.use(notFoundHandler);

    // Error handler
    this.app.use(errorHandler);
  }

  public async start(): Promise<void> {
    try {
      // Connect to Redis
      logger.info('Connecting to Redis...');
      await redis.connect();
      logger.info('Redis connected successfully');

      // Check database connection
      logger.info('Checking database connection...');
      const dbHealthy = await db.healthCheck();
      if (!dbHealthy) {
        throw new Error('Database health check failed');
      }
      logger.info('Database connected successfully');

      // Start server
      this.app.listen(config.app.port, () => {
        logger.info(`Server started on port ${config.app.port}`);
        logger.info(`Environment: ${config.app.env}`);
        logger.info(`API URL: ${config.app.url}`);
      });
    } catch (error) {
      logger.error('Failed to start server', { error });
      process.exit(1);
    }
  }

  public async stop(): Promise<void> {
    logger.info('Shutting down server...');
    await redis.disconnect();
    await db.close();
    logger.info('Server shutdown complete');
  }
}

// Create and start server
const server = new Server();

// Graceful shutdown
process.on('SIGTERM', async () => {
  logger.info('SIGTERM received');
  await server.stop();
  process.exit(0);
});

process.on('SIGINT', async () => {
  logger.info('SIGINT received');
  await server.stop();
  process.exit(0);
});

// Handle uncaught exceptions
process.on('uncaughtException', (error) => {
  logger.error('Uncaught exception', { error });
  process.exit(1);
});

process.on('unhandledRejection', (reason, promise) => {
  logger.error('Unhandled rejection', { reason, promise });
  process.exit(1);
});

// Start the server
server.start();

export default server;
