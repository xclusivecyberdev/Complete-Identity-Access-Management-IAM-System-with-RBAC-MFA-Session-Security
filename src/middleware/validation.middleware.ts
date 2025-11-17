import { Request, Response, NextFunction } from 'express';
import Joi from 'joi';

/**
 * Validate request body against schema
 */
export const validateBody = (schema: Joi.ObjectSchema) => {
  return (req: Request, res: Response, next: NextFunction): void => {
    const { error, value } = schema.validate(req.body, {
      abortEarly: false,
      stripUnknown: true,
    });

    if (error) {
      const messages = error.details.map((detail) => detail.message);
      res.status(400).json({
        error: 'Validation error',
        details: messages,
      });
      return;
    }

    req.body = value;
    next();
  };
};

/**
 * Validate request query against schema
 */
export const validateQuery = (schema: Joi.ObjectSchema) => {
  return (req: Request, res: Response, next: NextFunction): void => {
    const { error, value } = schema.validate(req.query, {
      abortEarly: false,
      stripUnknown: true,
    });

    if (error) {
      const messages = error.details.map((detail) => detail.message);
      res.status(400).json({
        error: 'Validation error',
        details: messages,
      });
      return;
    }

    req.query = value;
    next();
  };
};

/**
 * Validate request params against schema
 */
export const validateParams = (schema: Joi.ObjectSchema) => {
  return (req: Request, res: Response, next: NextFunction): void => {
    const { error, value } = schema.validate(req.params, {
      abortEarly: false,
      stripUnknown: true,
    });

    if (error) {
      const messages = error.details.map((detail) => detail.message);
      res.status(400).json({
        error: 'Validation error',
        details: messages,
      });
      return;
    }

    req.params = value;
    next();
  };
};
