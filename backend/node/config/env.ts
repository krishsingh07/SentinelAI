import crypto from 'crypto';
import dotenv from 'dotenv';
import path from 'path';
import { z } from 'zod';

dotenv.config();

const isProduction = process.env.NODE_ENV === 'production';

const buildFallbackJwtSecret = (): string | undefined => {
  if (isProduction) {
    return undefined;
  }

  return crypto.randomBytes(32).toString('hex');
};

const defaultDatabaseFile = process.env.VERCEL ? '/tmp/sentinel.db' : path.resolve(process.cwd(), 'sentinel.db');

const envSchema = z.object({
  PORT: z.coerce.number().int().positive().default(5000),
  NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
  JWT_SECRET: z.string().min(32).optional(),
  JWT_EXPIRES_IN: z.string().default('24h'),
  CORS_ORIGIN: z.string().default('http://localhost:5173,http://localhost:5174'),
  DATABASE_FILE: z.string().default(defaultDatabaseFile),
  GEMINI_API_KEY: z.string().optional().or(z.literal('')),
  OPENAI_API_KEY: z.string().optional().or(z.literal('')),
  DEFAULT_ADMIN_EMAIL: z.string().email().optional().or(z.literal('')),
  DEFAULT_ADMIN_PASSWORD: z.string().min(8).optional().or(z.literal(''))
});

const envInput = {
  ...process.env,
  JWT_SECRET: process.env.JWT_SECRET ?? buildFallbackJwtSecret()
};

const parsedEnv = envSchema.safeParse(envInput);

if (!parsedEnv.success) {
  console.error('[Configuration Error] Invalid environment variables:', parsedEnv.error.format());
  process.exit(1);
}

const resolvedEnv = parsedEnv.data;

if (resolvedEnv.NODE_ENV === 'production' && (!process.env.JWT_SECRET || process.env.JWT_SECRET.trim().length < 32)) {
  console.error('[Configuration Error] JWT_SECRET must be set in production via environment variables.');
  process.exit(1);
}

export const ENV = resolvedEnv;
