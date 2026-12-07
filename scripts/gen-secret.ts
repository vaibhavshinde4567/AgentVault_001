#!/usr/bin/env node
import crypto from 'node:crypto';

// Generates a 32-byte cryptographically secure random secret formatted as 64 hex characters
const secret = crypto.randomBytes(32).toString('hex');
console.log(secret);
