const express = require('express');
const jwt = require('jsonwebtoken');
const session = require('express-session');

const {
  PORT,
  SESSION_SECRET,
  JWT_SECRET
} = require('./config.js');

const customer_routes =
  require('./router/auth_users.js').authenticated;

const genl_routes =
  require('./router/general.js').general;

const app = express();

// Disable unnecessary framework information.
app.disable('x-powered-by');

// Parse JSON request bodies.
app.use(express.json());

// Configure customer sessions.
app.use('/customer', session({
  name: 'bookshop.sid',
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,

  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: false,
    maxAge: 60 * 60 * 1000
  }
}));

// Protect authenticated customer endpoints.
app.use('/customer/auth', function auth(req, res, next) {

  const authorization = req.session.authorization;

  if (!authorization || !authorization.accessToken) {
    return res.status(401).json({
      message: 'Unauthorized. Please log in first.'
    });
  }

  try {
    const decoded = jwt.verify(
      authorization.accessToken,
      JWT_SECRET,
      {
        algorithms: ['HS256']
      }
    );

    if (
      !decoded.username ||
      decoded.username !== authorization.username
    ) {
      return res.status(401).json({
        message: 'Invalid authentication session.'
      });
    }

    // Pass the verified username to protected routes.
    req.authenticatedUser = decoded.username;

    next();

  } catch (error) {

    return res.status(401).json({
      message: 'Invalid or expired authentication token.'
    });

  }
});

// Register application routes.
app.use('/customer', customer_routes);
app.use('/', genl_routes);

// Handle requests to unknown endpoints.
app.use((req, res) => {
  res.status(404).json({
    message: 'Endpoint not found.'
  });
});

// Handle unexpected errors.
app.use((err, req, res, next) => {
  console.error(err.message);

  if (err.type === 'entity.parse.failed') {
    return res.status(400).json({
      message: 'Invalid JSON request body.'
    });
  }

  res.status(500).json({
    message: 'Internal server error.'
  });
});

// Start the local Express server.
app.listen(PORT, '127.0.0.1', () => {
  console.log('Online Book Review server is running');
  console.log(`API address: http://localhost:${PORT}`);
});
