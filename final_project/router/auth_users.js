const express = require('express');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { promisify } = require('util');

const books = require('./booksdb.js');

const {
  JWT_SECRET,
  JWT_EXPIRATION
} = require('../config.js');

const regd_users = express.Router();

const users = [];

const scryptAsync = promisify(crypto.scrypt);

// Check whether a username is already registered.
const isValid = (username) => {
  return users.some(user => user.username === username);
};

// Verify a registered user's password asynchronously.
const authenticatedUser = async (username, password) => {

  const user = users.find(
    entry => entry.username === username
  );

  if (!user) {
    return false;
  }

  const derivedKey = await scryptAsync(
    password,
    user.salt,
    64
  );

  const storedHash = Buffer.from(
    user.passwordHash,
    'hex'
  );

  if (derivedKey.length !== storedHash.length) {
    return false;
  }

  return crypto.timingSafeEqual(
    derivedKey,
    storedHash
  );
};

// Check whether a book exists.
const bookExists = (isbn) => {
  return Object.prototype.hasOwnProperty.call(
    books,
    isbn
  );
};

// Task 7: Login as a registered customer.
regd_users.post('/login', async (req, res, next) => {

  const { username, password } = req.body || {};

  if (
    typeof username !== 'string' ||
    typeof password !== 'string' ||
    !username.trim() ||
    !password.trim()
  ) {
    return res.status(400).json({
      message: 'Username and password are required.'
    });
  }

  if (password.length > 128) {
    return res.status(400).json({
      message: 'Invalid password length.'
    });
  }

  const cleanUsername = username.trim();

  try {

    const valid = await authenticatedUser(
      cleanUsername,
      password
    );

    if (!valid) {
      return res.status(401).json({
        message: 'Invalid username or password.'
      });
    }

    // Regenerate the session after successful login.
    await new Promise((resolve, reject) => {
      req.session.regenerate(error => {
        if (error) {
          reject(error);
        } else {
          resolve();
        }
      });
    });

    // Generate a signed JWT.
    const accessToken = jwt.sign(
      { username: cleanUsername },
      JWT_SECRET,
      {
        algorithm: 'HS256',
        expiresIn: JWT_EXPIRATION
      }
    );

    // Store the JWT in the server-side session.
    req.session.authorization = {
      username: cleanUsername,
      accessToken
    };

    // Save the session before returning the response.
    await new Promise((resolve, reject) => {
      req.session.save(error => {
        if (error) {
          reject(error);
        } else {
          resolve();
        }
      });
    });

    return res.status(200).json({
      message: 'Customer successfully logged in.',
      username: cleanUsername
    });

  } catch (error) {
    return next(error);
  }
});

// Task 8: Add or modify a book review.
regd_users.put('/auth/review/:isbn', (req, res) => {

  const isbn = req.params.isbn;

  const username = req.authenticatedUser;

  const review = req.query.review ?? req.body?.review;

  if (!bookExists(isbn)) {
    return res.status(404).json({
      message: 'Book not found.'
    });
  }

  if (
    typeof review !== 'string' ||
    !review.trim()
  ) {
    return res.status(400).json({
      message: 'Review text is required.'
    });
  }

  if (review.length > 2000) {
    return res.status(400).json({
      message: 'Review must not exceed 2000 characters.'
    });
  }

  const reviews = books[isbn].reviews;

  const existingReview =
    Object.prototype.hasOwnProperty.call(
      reviews,
      username
    );

  // Store or update only the authenticated user's review.
  Object.defineProperty(reviews, username, {
    value: review.trim(),
    writable: true,
    enumerable: true,
    configurable: true
  });

  return res.status(existingReview ? 200 : 201).json({
    message: existingReview
      ? 'Book review successfully modified.'
      : 'Book review successfully added.',
    isbn,
    title: books[isbn].title,
    username,
    reviews
  });
});

// Task 9: Delete the authenticated user's review.
regd_users.delete('/auth/review/:isbn', (req, res) => {

  const isbn = req.params.isbn;

  const username = req.authenticatedUser;

  if (!bookExists(isbn)) {
    return res.status(404).json({
      message: 'Book not found.'
    });
  }

  const reviews = books[isbn].reviews;

  if (
    !Object.prototype.hasOwnProperty.call(
      reviews,
      username
    )
  ) {
    return res.status(404).json({
      message: 'You have no review to delete for this book.'
    });
  }

  // Delete only the authenticated user's own review.
  delete reviews[username];

  return res.status(200).json({
    message: 'Book review successfully deleted.',
    isbn,
    title: books[isbn].title,
    username,
    reviews
  });
});

module.exports.authenticated = regd_users;
module.exports.isValid = isValid;
module.exports.users = users;
module.exports.authenticatedUser = authenticatedUser;
