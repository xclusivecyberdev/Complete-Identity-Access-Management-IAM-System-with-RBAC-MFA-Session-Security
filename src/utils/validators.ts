import Joi from 'joi';

export class Validators {
  static readonly email = Joi.string().email().required();

  static readonly password = Joi.string()
    .min(8)
    .max(128)
    .pattern(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]/)
    .required()
    .messages({
      'string.pattern.base':
        'Password must contain at least one uppercase letter, one lowercase letter, one number, and one special character',
      'string.min': 'Password must be at least 8 characters long',
    });

  static readonly username = Joi.string()
    .alphanum()
    .min(3)
    .max(30)
    .required();

  static readonly uuid = Joi.string()
    .uuid()
    .required();

  static readonly registerSchema = Joi.object({
    email: this.email,
    username: this.username,
    password: this.password,
    first_name: Joi.string().max(100).optional(),
    last_name: Joi.string().max(100).optional(),
    phone_number: Joi.string()
      .pattern(/^\+?[1-9]\d{1,14}$/)
      .optional()
      .messages({
        'string.pattern.base': 'Phone number must be in E.164 format',
      }),
  });

  static readonly loginSchema = Joi.object({
    email: this.email,
    password: Joi.string().required(),
    device_fingerprint: Joi.string().optional(),
    mfa_code: Joi.string().length(6).optional(),
    remember_me: Joi.boolean().optional(),
  });

  static readonly passwordResetRequestSchema = Joi.object({
    email: this.email,
  });

  static readonly passwordResetSchema = Joi.object({
    token: Joi.string().required(),
    new_password: this.password,
  });

  static readonly changePasswordSchema = Joi.object({
    current_password: Joi.string().required(),
    new_password: this.password,
  });

  static readonly updateProfileSchema = Joi.object({
    first_name: Joi.string().max(100).optional(),
    last_name: Joi.string().max(100).optional(),
    phone_number: Joi.string()
      .pattern(/^\+?[1-9]\d{1,14}$/)
      .optional(),
  });

  static readonly setupSMSSchema = Joi.object({
    phone_number: Joi.string()
      .pattern(/^\+?[1-9]\d{1,14}$/)
      .required(),
  });

  static readonly verifyCodeSchema = Joi.object({
    code: Joi.string().length(6).required(),
  });

  static readonly verifyTOTPSchema = Joi.object({
    token: Joi.string().length(6).required(),
  });

  static readonly createRoleSchema = Joi.object({
    name: Joi.string().max(100).required(),
    description: Joi.string().max(500).optional(),
    permission_ids: Joi.array().items(this.uuid).min(1).required(),
  });

  static readonly assignRoleSchema = Joi.object({
    user_id: this.uuid,
    role_id: this.uuid,
    expires_at: Joi.date().optional(),
  });

  static readonly createOAuth2ClientSchema = Joi.object({
    name: Joi.string().max(255).required(),
    description: Joi.string().max(500).optional(),
    redirect_uris: Joi.array().items(Joi.string().uri()).min(1).required(),
    allowed_scopes: Joi.array()
      .items(Joi.string())
      .min(1)
      .required(),
    logo_url: Joi.string().uri().optional(),
    website_url: Joi.string().uri().optional(),
  });

  static readonly oauth2AuthorizeSchema = Joi.object({
    client_id: Joi.string().required(),
    redirect_uri: Joi.string().uri().required(),
    response_type: Joi.string().valid('code').required(),
    scope: Joi.string().required(),
    state: Joi.string().required(),
    code_challenge: Joi.string().optional(),
    code_challenge_method: Joi.string().valid('S256', 'plain').optional(),
  });

  static readonly oauth2TokenSchema = Joi.object({
    grant_type: Joi.string()
      .valid('authorization_code', 'refresh_token')
      .required(),
    code: Joi.string().when('grant_type', {
      is: 'authorization_code',
      then: Joi.required(),
    }),
    refresh_token: Joi.string().when('grant_type', {
      is: 'refresh_token',
      then: Joi.required(),
    }),
    client_id: Joi.string().required(),
    client_secret: Joi.string().required(),
    redirect_uri: Joi.string().uri().when('grant_type', {
      is: 'authorization_code',
      then: Joi.required(),
    }),
    code_verifier: Joi.string().optional(),
  });

  /**
   * Validate data against a schema
   */
  static validate<T>(schema: Joi.ObjectSchema, data: any): T {
    const { error, value } = schema.validate(data, {
      abortEarly: false,
      stripUnknown: true,
    });

    if (error) {
      const messages = error.details.map((detail) => detail.message).join(', ');
      throw new Error(`Validation error: ${messages}`);
    }

    return value as T;
  }
}
