const crypto = require('crypto');

module.exports = {
  PORT: Number(process.env.PORT || 5000),

  SESSION_SECRET:
    process.env.SESSION_SECRET ||
    crypto.randomBytes(32).toString('hex'),

  JWT_SECRET:
    process.env.JWT_SECRET ||
    crypto.randomBytes(32).toString('hex'),

  JWT_EXPIRATION: '1h'
};
